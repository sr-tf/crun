/*
 * crun - OCI runtime written in C
 *
 * Copyright (C) 2017, 2018, 2019, 2020, 2021 Giuseppe Scrivano <giuseppe@scrivano.org>
 * crun is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or
 * (at your option) any later version.
 *
 * crun is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with crun.  If not, see <http://www.gnu.org/licenses/>.
 */
#define _GNU_SOURCE

#include <config.h>
#include "../custom-handler.h"
#include "../container.h"
#include "../utils.h"
#include "../linux.h"
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <termios.h>
#include <time.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <errno.h>
#include <sys/param.h>
#include <sys/types.h>
#include <sys/sysmacros.h>
#include <fcntl.h>
#include <sched.h>
#include <ocispec/runtime_spec_schema_config_schema.h>

#ifdef HAVE_DLOPEN
#  include <dlfcn.h>
#endif

#ifdef HAVE_LIBKRUN
#  include <libkrun.h>
#endif

/* This allows us to build even with headers from older libkrun versions.
 * If the installed version of libkrun doesn't support this feature,
 * krun_add_net_unixstream() will return EINVAL.
 */
#ifndef NET_FLAG_DHCP_CLIENT
#  define NET_FLAG_DHCP_CLIENT (1 << 1)
#endif

/* TSI feature flags for krun_add_vsock; defined for building against older
 * libkrun headers that predate them.
 */
#ifndef KRUN_TSI_HIJACK_INET
#  define KRUN_TSI_HIJACK_INET (1 << 0)
#endif
#ifndef KRUN_TSI_HIJACK_UNIX
#  define KRUN_TSI_HIJACK_UNIX (1 << 1)
#endif

/* Flag for krun_add_vsock_port3; defined for building against older libkrun
 * headers that predate it.
 */
#ifndef KRUN_VSOCK_LISTEN_ANY_USER
#  define KRUN_VSOCK_LISTEN_ANY_USER (1 << 0)
#endif

/* Disk image formats for krun_add_disk2; defined for building against older
 * libkrun headers that predate them.
 */
#ifndef KRUN_DISK_FORMAT_RAW
#  define KRUN_DISK_FORMAT_RAW 0
#endif
#ifndef KRUN_DISK_FORMAT_QCOW2
#  define KRUN_DISK_FORMAT_QCOW2 1
#endif

/* libkrun has a hard-limit of 16 vCPUs per microVM. */
#define LIBKRUN_MAX_VCPUS 16

/* If the user doesn't configure the RAM amount, fallback to this value. */
#define LIBKRUN_DEFAULT_RAM_MIB 1024

/* The minimum amount of RAM for a viable microVM is 128 MB. */
#define LIBKRUN_MINIMUM_RAM_MIB 128

/* crun dumps the container configuration into this file, which will be read by
 * libkrun to set up the environment for the workload inside the microVM.
 */
#define KRUN_CONFIG_FILE ".krun_config.json"

/* The presence of this file indicates this is a container intended to be run
 * as a confidential workload inside a SEV-powered TEE.
 */
#define KRUN_SEV_FILE "/krun-sev.json"

/* This file contains configuration parameters for the microVM. crun needs to
 * read and parse it, using the information obtained from it to configure
 * libkrun as required.
 */
#define KRUN_VM_FILE "/.krun_vm.json"

#define KRUN_FLAVOR_AWS_NITRO "aws-nitro"
#define KRUN_FLAVOR_SEV "sev"

#define PASST_FD_PARENT 0
#define PASST_FD_CHILD 1

/* The vsock port inside the microVM where the libkrun init exec server
 * listens ("krun" in ASCII).  Enabled with the "krun.exec_server"
 * annotation, it is used to implement exec for krun containers.
 */
#define KRUN_EXEC_VSOCK_PORT 0x6b72756e

/* Path, inside the container rootfs, of the unix socket that libkrun
 * connects to the exec server vsock port.  It lives in /tmp so that it
 * can be created even when the VMM runs as a non-root user or the rootfs
 * is read-only.
 */
#define KRUN_EXEC_SOCK_FILE "/tmp/.krun_exec.sock"

/* How long to wait for the exec server in the microVM to become reachable.
 * The VM might still be booting when the first exec request comes in.
 */
#define KRUN_EXEC_CONNECT_TIMEOUT_SEC 15

/* Frame types for the exec server protocol.  Each frame is 1 byte of type
 * followed by a 4 bytes little-endian payload length and the payload.
 */
#define EXEC_FRAME_HELLO 0
#define EXEC_FRAME_REQUEST 1
#define EXEC_FRAME_STDIN 2
#define EXEC_FRAME_STDOUT 3
#define EXEC_FRAME_STDERR 4
#define EXEC_FRAME_STDIN_EOF 5
#define EXEC_FRAME_WINSIZE 6
#define EXEC_FRAME_EXIT 7
#define EXEC_FRAME_ERROR 8
#define EXEC_FRAME_SIGNAL 9

#define EXEC_MAX_PAYLOAD (1024 * 1024)
#define EXEC_IO_BUF_SIZE (64 * 1024)

struct krun_config
{
  void *handle;
  void *handle_sev;
  void *handle_awsnitro;
  bool sev;
  bool awsnitro;
  int32_t ctx_id;
  int32_t ctx_id_sev;
  int32_t ctx_id_awsnitro;
  bool has_kvm;
  bool has_awsnitro;
  int passt_fds[2];
  int passt_launcher_fd;
  pid_t passt_launcher_pid;
  int kvm_fd;
  json_object *config_doc;
  json_object *config_tree;
  bool use_passt;
  /* When set (krun.root_disk annotation), boot from this raw ext4 image as
     the block-device root instead of the virtiofs rootfs.  */
  const char *root_disk;
};

/* libkrun handler.  */
#if HAVE_DLOPEN && HAVE_LIBKRUN

static int libkrun_start_passt (struct krun_config *kconf);

static int32_t
libkrun_create_context (void *handle, libcrun_error_t *err)
{
  int32_t (*krun_create_ctx) ();
  int32_t ctx_id;

  krun_create_ctx = dlsym (handle, "krun_create_ctx");
  if (krun_create_ctx == NULL)
    return crun_make_error (err, 0, "could not find symbol in the krun library");

  ctx_id = krun_create_ctx ();
  if (UNLIKELY (ctx_id < 0))
    return crun_make_error (err, -ctx_id, "could not create krun context");

  return ctx_id;
}

static int
libkrun_configure_kernel (uint32_t ctx_id, void *handle, json_object *config_tree, libcrun_error_t *err)
{
  int32_t (*krun_set_kernel) (uint32_t ctx_id, const char *kernel_path,
                              uint32_t kernel_format, const char *initrd_path, const char *kernel_cmdline);
  json_object *kernel_path = NULL;
  json_object *kernel_format = NULL;
  json_object *val_initrd_path = NULL;
  json_object *val_kernel_cmdline = NULL;
  const char *initrd_path = NULL;
  const char *kernel_cmdline = NULL;
  int ret;

  /* kernel_path and kernel_format must be present */
  kernel_path = json_object_object_get (config_tree, "kernel_path");
  if (kernel_path == NULL || ! json_object_is_type (kernel_path, json_type_string))
    return 0;

  kernel_format = json_object_object_get (config_tree, "kernel_format");
  if (kernel_format == NULL || ! json_object_is_type (kernel_format, json_type_int))
    return 0;

  /* initrd and kernel_cmdline are optional */
  val_initrd_path = json_object_object_get (config_tree, "initrd_path");
  if (val_initrd_path != NULL && json_object_is_type (val_initrd_path, json_type_string))
    initrd_path = json_object_get_string (val_initrd_path);

  val_kernel_cmdline = json_object_object_get (config_tree, "kernel_cmdline");
  if (val_kernel_cmdline != NULL && json_object_is_type (val_kernel_cmdline, json_type_string))
    kernel_cmdline = json_object_get_string (val_kernel_cmdline);

  krun_set_kernel = dlsym (handle, "krun_set_kernel");
  if (krun_set_kernel == NULL)
    return crun_make_error (err, 0, "could not find symbol in krun library");

  ret = krun_set_kernel (ctx_id,
                         json_object_get_string (kernel_path),
                         (uint32_t) json_object_get_int64 (kernel_format),
                         initrd_path, kernel_cmdline);

  if (UNLIKELY (ret < 0))
    return crun_make_error (err, -ret, "could not configure a krun external kernel");

  return 0;
}

static int
libkrun_enable_virtio_gpu (struct krun_config *kconf, uint32_t virgl_flags)
{
  int32_t (*krun_set_gpu_options) (uint32_t ctx_id, uint32_t virgl_flags);
  krun_set_gpu_options = dlsym (kconf->handle, "krun_set_gpu_options");

  // ignore if dlsym fails
  if (krun_set_gpu_options == NULL)
    return 0;

  return krun_set_gpu_options (kconf->ctx_id, virgl_flags);
}

static int
libkrun_read_vm_config (struct krun_config *kconf, int rootfsfd, const char *rootfs, libcrun_error_t *err)
{
  int ret;
  cleanup_free char *config = NULL;
  cleanup_close int fd = -1;

  fd = safe_openat (rootfsfd, rootfs, KRUN_VM_FILE, O_RDONLY | O_CLOEXEC | O_NOFOLLOW, 0, err);
  if (fd < 0)
    {
      // The configuration file is optional, don't generate an error if it's missing.
      if (errno == ENOENT)
        {
          crun_error_release (err);
          return 0;
        }
      return fd;
    }

  ret = read_all_fd (fd, "krun configuration file", &config, NULL, err);
  if (UNLIKELY (ret < 0))
    return ret;

  ret = parse_json_file (&kconf->config_doc, config, NULL, err);
  if (UNLIKELY (ret < 0))
    return ret;

  kconf->config_tree = kconf->config_doc;
  return 0;
}

/*
 * Default to parsing the OCI annotations to find the specified microVM
 * attribute. If the desired attribute is not found within the OCI annotations
 * or the krun_vm.json file, then return a negative integer.
 *
 * The configuration precedence is as follows:
 * OCI annotations -> krun_vm.json.
 */
static int
libkrun_parse_resource_configuration (json_object *config_tree, libcrun_container_t *container, const char *annotation, const char *key)
{
  char *val_str, *endptr;
  int val = -1;
  json_object *val_json = NULL;

  val_str = (char *) find_annotation (container, annotation);
  if (val_str != NULL)
    {
      errno = 0;
      val = (int) strtol (val_str, &endptr, 10);
      if (errno != 0 || endptr == val_str || *endptr != '\0')
        /* Annotations value is not a valid integer. */
        error (EXIT_FAILURE, 0, "krun annotation %s value cannot be converted to an integer", annotation);

      if (val < 0)
        error (EXIT_FAILURE, 0, "krun annotation %s value must be a positive integer", annotation);

      return val;
    }
  else if (config_tree != NULL)
    {
      val_json = json_object_object_get (config_tree, key);
      if (val_json == NULL)
        return val;
      if (! json_object_is_type (val_json, json_type_int))
        error (EXIT_FAILURE, 0, "krun krun_vm.json %s value is not an integer", key);

      val = (int) json_object_get_int64 (val_json);
    }

  return val;
}

static int
libkrun_configure_vm (uint32_t ctx_id, void *handle, struct krun_config *kconf, libcrun_container_t *container, libcrun_error_t *err)
{
  runtime_spec_schema_config_schema *def = container->container_def;
  int32_t (*krun_set_vm_config) (uint32_t ctx_id, uint8_t num_vcpus, uint32_t ram_mib);
  int32_t (*krun_add_net_unixstream) (uint32_t ctx_id, const char *c_path, int fd, uint8_t *const c_mac, uint32_t features, uint32_t flags);
  int cpus, ram_mib, gpu_flags, nested_virt, exec_server, nofile, ret;
  cpu_set_t set;

  cpus = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.cpus", "cpus");
  if (cpus <= 0)
    {
      CPU_ZERO (&set);
      if (sched_getaffinity (getpid (), sizeof (set), &set) == 0)
        cpus = MIN (CPU_COUNT (&set), LIBKRUN_MAX_VCPUS);
      else
        cpus = 1;
    }

  ram_mib = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.ram_mib", "ram_mib");
  if (ram_mib <= LIBKRUN_MINIMUM_RAM_MIB)
    {
      if (def && def->linux && def->linux->resources && def->linux->resources->memory
          && def->linux->resources->memory->limit_present)
        ram_mib = def->linux->resources->memory->limit / (1024 * 1024);
      else
        ram_mib = LIBKRUN_DEFAULT_RAM_MIB;
    }

  krun_set_vm_config = dlsym (handle, "krun_set_vm_config");

  if (krun_set_vm_config == NULL)
    return crun_make_error (err, 0, "could not find symbol in the krun library");

  ret = krun_set_vm_config (ctx_id, cpus, ram_mib);
  if (UNLIKELY (ret < 0))
    return crun_make_error (err, -ret, "could not set krun vm configuration");

  gpu_flags = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.gpu_flags", "gpu_flags");
  if (gpu_flags > 0)
    {
      if (access ("/dev/dri", F_OK) != 0)
        return crun_make_error (err, errno, "gpu requested but /dev/dri is not available");

      if (access ("/usr/libexec/virgl_render_server", F_OK) != 0)
        return crun_make_error (err, errno, "gpu requested but virgl_render_server is not available");

      ret = libkrun_enable_virtio_gpu (kconf, gpu_flags);
      if (UNLIKELY (ret < 0))
        return crun_make_error (err, -ret, "could not enable virtio gpu");
    }

  nested_virt = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.nested_virt", "nested_virt");
  if (nested_virt > 0)
    {
      int32_t (*krun_check_nested_virt) (void);
      int32_t (*krun_set_nested_virt) (uint32_t ctx_id, bool enabled);

      krun_check_nested_virt = dlsym (handle, "krun_check_nested_virt");
      if (krun_check_nested_virt != NULL && krun_check_nested_virt () != 1)
        libcrun_warning ("nested virtualization requested but may not be supported on this host");

      krun_set_nested_virt = dlsym (handle, "krun_set_nested_virt");
      if (krun_set_nested_virt == NULL)
        return crun_make_error (err, 0, "could not find symbol `krun_set_nested_virt` in the krun library");

      ret = krun_set_nested_virt (ctx_id, true);
      if (UNLIKELY (ret < 0))
        return crun_make_error (err, -ret, "could not enable nested virtualization");
    }

  /* Apply the rlimits from the OCI configuration inside the microVM, so
     that the workload gets the same limits as with a regular container
     instead of the guest kernel defaults.  The "krun.nofile" annotation
     overrides RLIMIT_NOFILE: unlike the OCI rlimits, which are also
     applied to the VMM process and are therefore bounded by the host
     hard limit, it is only applied by the guest init.  */
  nofile = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.nofile", "nofile");
  if (nofile > 0 || (def && def->process && def->process->rlimits_len > 0))
    {
      int32_t (*krun_set_rlimits) (uint32_t ctx_id, const char *const rlimits[]);
      size_t rlimits_len = def && def->process ? def->process->rlimits_len : 0;
      cleanup_free char **rlimits_strv = NULL;
      size_t i, n = 0;

      krun_set_rlimits = dlsym (handle, "krun_set_rlimits");
      if (krun_set_rlimits == NULL)
        return crun_make_error (err, 0, "could not find symbol `krun_set_rlimits` in the krun library");

      rlimits_strv = xmalloc0 ((rlimits_len + 2) * sizeof (char *));
      for (i = 0; i < rlimits_len; i++)
        {
          runtime_spec_schema_config_schema_process_rlimits_element *rlimit = def->process->rlimits[i];
          int resource = libcrun_get_rlimit_resource (rlimit->type);

          if (resource < 0)
            {
              libcrun_warning ("unknown rlimit `%s` not applied to the microVM", rlimit->type);
              continue;
            }

          xasprintf (&rlimits_strv[n++], "%d=%llu:%llu", resource,
                     (unsigned long long) rlimit->soft, (unsigned long long) rlimit->hard);
        }

      /* Appended last, so it takes precedence over an OCI RLIMIT_NOFILE.  */
      if (nofile > 0)
        xasprintf (&rlimits_strv[n++], "%d=%d:%d", RLIMIT_NOFILE, nofile, nofile);

      ret = n > 0 ? krun_set_rlimits (ctx_id, (const char *const *) rlimits_strv) : 0;

      for (i = 0; i < n; i++)
        free (rlimits_strv[i]);

      if (UNLIKELY (ret < 0))
        return crun_make_error (err, -ret, "could not set the microVM rlimits");
    }

  /* Environment variables for the guest init.  krun_set_env replaces the
     entire environment, so every variable that must reach it has to be
     collected here and set with a single call.  */
  {
    char port_env[64], watches_env[64], instances_env[64], binds_env[4096];
    const char *guest_env[10];
    size_t genv_n = 0;
    int honor_user, watches, instances;

    exec_server = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.exec_server", "exec_server");
    if (exec_server > 0)
      {
        int32_t (*krun_add_vsock_port2) (uint32_t ctx_id, uint32_t port, const char *c_filepath, bool listen);
        int32_t (*krun_add_vsock_port3) (uint32_t ctx_id, uint32_t port, const char *c_filepath, bool listen, uint32_t flags);

        if (kconf->sev || kconf->awsnitro)
          return crun_make_error (err, 0, "the exec server is not supported with the sev and aws-nitro flavors");

        krun_add_vsock_port2 = dlsym (handle, "krun_add_vsock_port2");
        krun_add_vsock_port3 = dlsym (handle, "krun_add_vsock_port3");
        if (krun_add_vsock_port2 == NULL && krun_add_vsock_port3 == NULL)
          return crun_make_error (err, 0, "exec server requested but could not find symbol `krun_add_vsock_port2` in the krun library");

        /* Newer libkrun (>= 2.0) requires the vsock device to be enabled
           explicitly before mapping a port; older versions create it
           implicitly.  When passt provides networking the exec port only
           needs a plain vsock; otherwise enable TSI hijacking so the
           default TSI networking keeps working.  Best-effort: ignore EEXIST
           and the symbol being absent on older libkrun.  */
        {
          int32_t (*krun_add_vsock) (uint32_t ctx_id, uint32_t tsi_features);
          uint32_t tsi_features = kconf->use_passt ? 0 : (KRUN_TSI_HIJACK_INET | KRUN_TSI_HIJACK_UNIX);

          krun_add_vsock = dlsym (handle, "krun_add_vsock");
          if (krun_add_vsock != NULL)
            krun_add_vsock (ctx_id, tsi_features);
        }

        /* Remove a stale socket possibly left by a previous run of this container.  */
        unlink (KRUN_EXEC_SOCK_FILE);

        /* The exec proxy connects to this socket after dropping to the exec
           process's user, which may differ from the user that owns the
           socket, so request a socket connectable by any user in the
           container (it is protected by the container's private mount
           namespace).  krun_add_vsock_port3 is only in newer libkrun; fall
           back to port2, in which case exec only works as the socket owner.  */
        if (krun_add_vsock_port3 != NULL)
          ret = krun_add_vsock_port3 (ctx_id, KRUN_EXEC_VSOCK_PORT, KRUN_EXEC_SOCK_FILE, true, KRUN_VSOCK_LISTEN_ANY_USER);
        else
          ret = krun_add_vsock_port2 (ctx_id, KRUN_EXEC_VSOCK_PORT, KRUN_EXEC_SOCK_FILE, true);
        if (UNLIKELY (ret < 0))
          return crun_make_error (err, -ret, "could not configure the krun exec vsock port");

        snprintf (port_env, sizeof (port_env), "KRUN_EXEC_PORT=%u", KRUN_EXEC_VSOCK_PORT);
        guest_env[genv_n++] = port_env;
      }

    /* Run the workload as the user from the OCI configuration, instead of
       the libkrun default of running everything as root.  */
    honor_user = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.honor_user", "honor_user");
    if (honor_user > 0)
      guest_env[genv_n++] = "KRUN_HONOR_USER=1";

    /* Raise the inotify limits in the guest, e.g. for IDE file watchers.  */
    watches = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.inotify_max_user_watches", "inotify_max_user_watches");
    if (watches > 0)
      {
        snprintf (watches_env, sizeof (watches_env), "KRUN_INOTIFY_WATCHES=%d", watches);
        guest_env[genv_n++] = watches_env;
      }

    instances = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.inotify_max_user_instances", "inotify_max_user_instances");
    if (instances > 0)
      {
        snprintf (instances_env, sizeof (instances_env), "KRUN_INOTIFY_INSTANCES=%d", instances);
        guest_env[genv_n++] = instances_env;
      }

    /* Block-device root: tell init to pivot from the virtiofs root to the
       ext4 image, and which host bind mounts to carry across the pivot
       (otherwise they would be dropped).  init reads these from the env; we
       set them here rather than via krun_set_root_disk_remount so the
       container rootfs stays the boot root and the binds remain reachable.
       Host binds have an absolute source path; virtual filesystems
       (proc/sysfs/tmpfs/...) do not.  */
    if (kconf->root_disk != NULL)
      {
        int off = snprintf (binds_env, sizeof (binds_env), "KRUN_BLOCK_ROOT_BINDS=");
        bool any = false;
        size_t i;

        guest_env[genv_n++] = "KRUN_BLOCK_ROOT_DEVICE=/dev/vda";
        guest_env[genv_n++] = "KRUN_BLOCK_ROOT_FSTYPE=ext4";
        /* Note: no mount data string here.  Generic flags like noatime are
           MS_* flags, not ext4 data options — passing them as data makes ext4
           mount fail with EINVAL.  */

        for (i = 0; i < def->mounts_len && off > 0 && (size_t) off < sizeof (binds_env); i++)
          {
            const char *dst = def->mounts[i]->destination;
            const char *src = def->mounts[i]->source;

            if (src == NULL || src[0] != '/' || dst == NULL || dst[0] != '/')
              continue;

            /* Never carry the mount that backs the root-disk image into the
               guest.  The VMM already holds that image open as the virtio-blk
               device (opened before the pivot), so the guest does not need it;
               re-exposing its directory would hand the guest read/write access
               to its own backing store — and any siblings in the same mount,
               e.g. the shared base image — which is a needless escape/tamper
               surface.  Match the mount whose destination is a path-prefix of
               root_disk (dst, then a '/' or end).  */
            if (kconf->root_disk != NULL)
              {
                size_t dlen = strlen (dst);
                if (strncmp (kconf->root_disk, dst, dlen) == 0
                    && (kconf->root_disk[dlen] == '/' || kconf->root_disk[dlen] == '\0'))
                  continue;
              }

            off += snprintf (binds_env + off, sizeof (binds_env) - off, "%s%s", any ? ":" : "", dst);
            any = true;
          }

        if (any && off > 0 && (size_t) off < sizeof (binds_env))
          guest_env[genv_n++] = binds_env;
      }

    if (genv_n > 0)
      {
        int32_t (*krun_set_env) (uint32_t ctx_id, const char *const envp[]);

        guest_env[genv_n] = NULL;

        krun_set_env = dlsym (handle, "krun_set_env");
        if (krun_set_env == NULL)
          return crun_make_error (err, 0, "could not find symbol `krun_set_env` in the krun library");

        ret = krun_set_env (ctx_id, guest_env);
        if (UNLIKELY (ret < 0))
          return crun_make_error (err, -ret, "could not set the krun guest environment variables");
      }
  }

  if (kconf->use_passt)
    {
      krun_add_net_unixstream = dlsym (handle, "krun_add_net_unixstream");
      if (krun_add_net_unixstream == NULL)
        return crun_make_error (err, 0, "could not find symbol `krun_add_net_unixstream` in the krun library");

      uint8_t mac[] = { 0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xee };
      ret = krun_add_net_unixstream (ctx_id, NULL, kconf->passt_fds[PASST_FD_PARENT], &mac[0], COMPAT_NET_FEATURES, NET_FLAG_DHCP_CLIENT);
      if (UNLIKELY (ret == -EINVAL))
        ret = krun_add_net_unixstream (ctx_id, NULL, kconf->passt_fds[PASST_FD_PARENT], &mac[0], COMPAT_NET_FEATURES, 0);
      if (UNLIKELY (ret < 0))
        return crun_make_error (err, -ret, "could not set krun net configuration");
    }

  if (kconf->config_tree != NULL)
    {
      /* Try to configure an external kernel. If the configuration file doesn't
       * specify a kernel, libkrun automatically fall back to using libkrunfw,
       * if the library is present and was loaded while creating the context.
       */
      ret = libkrun_configure_kernel (ctx_id, handle, kconf->config_tree, err);
      if (UNLIKELY (ret))
        return ret;
    }

  return 0;
}

static int
libkrun_configure_flavor (void *cookie, json_object *config_tree, libcrun_container_t *container, libcrun_error_t *err)
{
  int ret, sev_indicated = 0, awsnitro_indicated = 0;
  struct krun_config *kconf = (struct krun_config *) cookie;
  json_object *val_flavor = NULL;
  const char *flavor = NULL;
  void *close_handles[2];

  close_handles[0] = NULL;
  close_handles[1] = NULL;

  // Check if the user provided the krun variant through OCI annotations.
  flavor = find_annotation (container, "krun.variant");
  if (flavor == NULL && config_tree != NULL)
    {
      // If the user doesn't specify a variant via OCI annotations, check the krun VM config to see if the "flavor" field was populated.
      val_flavor = json_object_object_get (config_tree, "flavor");
      if (val_flavor != NULL && json_object_is_type (val_flavor, json_type_string))
        flavor = json_object_get_string (val_flavor);
    }

  if (flavor != NULL)
    {
      sev_indicated |= strcmp (flavor, KRUN_FLAVOR_SEV) == 0;
      awsnitro_indicated |= strcmp (flavor, KRUN_FLAVOR_AWS_NITRO) == 0;
    }

  // To maintain backward compatibility, also use the SEV flavor if the
  // KRUN_SEV_FILE was found.
  sev_indicated |= access (KRUN_SEV_FILE, F_OK) == 0;

  if (sev_indicated)
    {
      if (kconf->handle_sev == NULL)
        error (EXIT_FAILURE, 0, "the container requires libkrun-sev but it's not available");

      close_handles[0] = kconf->handle;
      close_handles[1] = kconf->handle_awsnitro;

      kconf->handle = kconf->handle_sev;
      kconf->ctx_id = kconf->ctx_id_sev;
      kconf->sev = true;
    }
  else if (awsnitro_indicated)
    {
      if (kconf->handle_awsnitro == NULL)
        error (EXIT_FAILURE, 0, "the container requires libkrun-awsnitro but it's not available");

      close_handles[0] = kconf->handle;
      close_handles[1] = kconf->handle_sev;

      kconf->handle = kconf->handle_awsnitro;
      kconf->ctx_id = kconf->ctx_id_awsnitro;
      kconf->awsnitro = true;
    }
  else
    {
      if (kconf->handle == NULL)
        error (EXIT_FAILURE, 0, "the container requires libkrun but it's not available");

      close_handles[0] = kconf->handle_sev;
      close_handles[1] = kconf->handle_awsnitro;
    }

  // We no longer need the other two libkrun handles.
  for (int i = 0; i < 2; i++)
    {
      if (close_handles[i] == NULL)
        continue;

      ret = dlclose (close_handles[i]);
      if (UNLIKELY (ret != 0))
        return crun_make_error (err, 0, "could not unload handle: `%s`", dlerror ());
    }

  return 0;
}

static int
libkrun_exec (void *cookie, libcrun_container_t *container, const char *pathname, char *const argv[])
{
  runtime_spec_schema_config_schema *def = container->container_def;
  int32_t (*krun_set_log_level) (uint32_t level);
  int (*krun_start_enter) (uint32_t ctx_id);
  int32_t (*krun_add_virtiofs2) (uint32_t ctx_id, const char *c_tag, const char *c_path, uint64_t shm_size);
  int32_t (*krun_set_root_disk) (uint32_t ctx_id, const char *disk_path);
  int32_t (*krun_set_tee_config_file) (uint32_t ctx_id, const char *file_path);
  int32_t (*krun_set_console_output) (uint32_t ctx_id, const char *c_filepath);
  int32_t (*krun_set_exec) (uint32_t ctx_id, const char *exec_path,
                            const char *const argv[], const char *const envp[]);
  struct krun_config *kconf = (struct krun_config *) cookie;
  void *handle;
  int32_t ctx_id, ret;
  libcrun_error_t err;

  ret = libkrun_configure_flavor (cookie, kconf->config_tree, container, &err);
  if (UNLIKELY (ret < 0))
    {
      int errcode = crun_error_get_errno (&err);
      crun_error_release (&err);
      error (EXIT_FAILURE, errcode, "unable to configure libkrun flavor");
    }

  // /dev/kvm is required for all non AWS nitro workloads.
  if (! kconf->awsnitro && ! kconf->has_kvm)
    error (EXIT_FAILURE, 0, "`/dev/kvm` unavailable");

  /* Spawn passt now instead of at configure time: the container network
     namespace is guaranteed to be fully set up at this point.  */
  if (kconf->use_passt)
    {
      ret = libkrun_start_passt (kconf);
      if (UNLIKELY (ret < 0))
        error (EXIT_FAILURE, 0, "could not start passt");
    }

  handle = kconf->handle;
  ctx_id = kconf->ctx_id;

  krun_start_enter = dlsym (handle, "krun_start_enter");
  if (krun_start_enter == NULL)
    error (EXIT_FAILURE, 0, "could not find symbol in the krun library");

  /* Set log level according to crun's verbosity.  krun_set_log_level was
     removed in newer libkrun releases, so treat it as optional. */
  krun_set_log_level = dlsym (handle, "krun_set_log_level");
  if (krun_set_log_level != NULL)
    switch (libcrun_get_verbosity ())
      {
      case LIBCRUN_VERBOSITY_DEBUG:
        krun_set_log_level (KRUN_LOG_LEVEL_DEBUG);
        break;
      case LIBCRUN_VERBOSITY_WARNING:
        krun_set_log_level (KRUN_LOG_LEVEL_WARN);
        break;
      default:
        krun_set_log_level (KRUN_LOG_LEVEL_ERROR);
        break;
      }

  if (kconf->sev)
    {
      krun_set_root_disk = dlsym (handle, "krun_set_root_disk");
      krun_set_tee_config_file = dlsym (handle, "krun_set_tee_config_file");
      if (krun_set_root_disk == NULL || krun_set_tee_config_file == NULL)
        error (EXIT_FAILURE, 0, "could not find symbol in `libkrun-sev.so`");

      ret = krun_set_root_disk (ctx_id, "/disk.img");
      if (UNLIKELY (ret < 0))
        error (EXIT_FAILURE, -ret, "could not set root disk");

      ret = krun_set_tee_config_file (ctx_id, KRUN_SEV_FILE);
      if (UNLIKELY (ret < 0))
        error (EXIT_FAILURE, -ret, "could not set krun tee config file");
    }
  else
    {
      json_object *val_virtiofs_tag = NULL;
      json_object *val_virtiofs_shm_size = NULL;
      const char *virtiofs_tag = NULL;
      // Default to a conservative DAX size of 512MB, just like krun_set_root() does.
      uint64_t virtiofs_shm_size = 512 * 1024 * 1024ULL;

      if (kconf->config_tree != NULL)
        {
          val_virtiofs_tag = json_object_object_get (kconf->config_tree, "virtiofs_tag");
          if (val_virtiofs_tag != NULL && json_object_is_type (val_virtiofs_tag, json_type_string))
            virtiofs_tag = json_object_get_string (val_virtiofs_tag);

          val_virtiofs_shm_size = json_object_object_get (kconf->config_tree, "virtiofs_shm_size");
          if (val_virtiofs_shm_size != NULL && json_object_is_type (val_virtiofs_shm_size, json_type_int))
            virtiofs_shm_size = json_object_get_uint64 (val_virtiofs_shm_size);
        }

      if (virtiofs_tag == NULL)
        virtiofs_tag = "/dev/root";

      krun_add_virtiofs2 = dlsym (handle, "krun_add_virtiofs2");

      if (krun_add_virtiofs2 == NULL)
        error (EXIT_FAILURE, 0, "could not find symbol `krun_add_virtiofs2` in `libkrun.so`");

      ret = krun_add_virtiofs2 (ctx_id, virtiofs_tag, "/", virtiofs_shm_size);
      if (UNLIKELY (ret < 0))
        error (EXIT_FAILURE, -ret, "could not add virtiofs root with tag `%s`", virtiofs_tag);

      /* Optionally boot from a block-device root image (krun.root_disk),
         typically a qcow2 COW overlay backed by a raw base built from the
         container image.  The virtiofs export above is kept: libkrun's init
         boots on it, then pivots to the block device, carrying the host bind
         mounts across (see KRUN_BLOCK_ROOT_BINDS, set in configure_vm).  This
         gives the whole rootfs near-native metadata speed instead of paying
         the virtiofs host round-trip for every stat/open.  Format defaults to
         qcow2 for a .qcow2 path, else raw; override with krun.root_disk_format
         (raw|qcow2).  */
      {
        const char *root_disk = find_annotation (container, "krun.root_disk");
        const char *root_disk_format = find_annotation (container, "krun.root_disk_format");

        if (root_disk == NULL && kconf->config_tree != NULL)
          {
            json_object *val = json_object_object_get (kconf->config_tree, "root_disk");
            if (val != NULL && json_object_is_type (val, json_type_string))
              root_disk = json_object_get_string (val);
          }

        /* Skip gracefully if the image has not been built yet (e.g. the very
           first container start, before the host build step has run): fall
           back to the virtiofs root rather than failing to boot.  Warn loudly
           so a misconfigured disk is not mistaken for a silent slowdown.  */
        if (root_disk != NULL && root_disk[0] != '\0' && access (root_disk, R_OK) != 0)
          {
            libcrun_warning ("krun.root_disk `%s` not readable (%s); booting from the (slower) virtiofs root",
                             root_disk, strerror (errno));
            root_disk = NULL;
          }

        if (root_disk != NULL && root_disk[0] != '\0')
          {
            int32_t (*krun_add_disk2) (uint32_t ctx_id, const char *block_id, const char *disk_path, uint32_t disk_format, bool read_only);
            uint32_t disk_format;

            /* Choose the image format.  Never probe (a probed format on an
               image a guest can rewrite is a security hazard); decide from the
               annotation or the filename. */
            if (root_disk_format != NULL)
              {
                if (strcmp (root_disk_format, "qcow2") == 0)
                  disk_format = KRUN_DISK_FORMAT_QCOW2;
                else if (strcmp (root_disk_format, "raw") == 0)
                  disk_format = KRUN_DISK_FORMAT_RAW;
                else
                  error (EXIT_FAILURE, 0, "invalid krun.root_disk_format `%s`, expected `raw` or `qcow2`", root_disk_format);
              }
            else
              {
                size_t len = strlen (root_disk);
                disk_format = (len >= 6 && strcmp (root_disk + len - 6, ".qcow2") == 0)
                                ? KRUN_DISK_FORMAT_QCOW2
                                : KRUN_DISK_FORMAT_RAW;
              }

            /* Attach as a virtio-blk device.  We deliberately do NOT use
               krun_set_root_disk_remount: it discards the container rootfs and
               builds an init-only dummy virtiofs root, which would drop the OCI
               bind mounts.  Instead we keep the container rootfs virtiofs as the
               boot root and let our init pivot to the block device itself,
               carrying the bind mounts across (KRUN_BLOCK_ROOT_* env, set in
               configure_vm).  krun_add_disk2 handles qcow2 (incl. backing
               files); it requires libkrun built with BLK=1. */
            krun_add_disk2 = dlsym (handle, "krun_add_disk2");
            if (krun_add_disk2 == NULL)
              error (EXIT_FAILURE, 0, "krun.root_disk requested but `krun_add_disk2` is missing from libkrun (build with BLK=1)");

            ret = krun_add_disk2 (ctx_id, "root", root_disk, disk_format, false);
            if (UNLIKELY (ret < 0))
              error (EXIT_FAILURE, -ret, "could not add root disk `%s`", root_disk);

            kconf->root_disk = root_disk;
          }
      }
    }

  if (kconf->awsnitro)
    {
      krun_set_console_output = dlsym (handle, "krun_set_console_output");
      krun_set_exec = dlsym (handle, "krun_set_exec");
      if (krun_set_console_output == NULL || krun_set_exec == NULL)
        error (EXIT_FAILURE, 0, "could not find symbol in `libkrun-awsnitro.so`");

      // Redirect all enclave output (read from vsock) to stdout.
      ret = krun_set_console_output (ctx_id, "/dev/stdout");
      if (UNLIKELY (ret < 0))
        error (EXIT_FAILURE, -ret, "could not redirect enclave output to stdout");

      ret = krun_set_exec (ctx_id, pathname, (const char *const *) argv,
                           (const char *const *) def->process->env);
      if (UNLIKELY (ret < 0))
        error (EXIT_FAILURE, -ret, "could not set enclave execution arguments");
    }
  else
    {
      /* libkrun >= 2.0 no longer creates an implicit console: the console must
         be added explicitly, or the kernel's `console=hvc0` has no device
         behind it and the workload's stdio is silently discarded (it runs and
         its exit code is returned, but no output is relayed).  Add a default
         virtio-console wired to our stdin/stdout/stderr.  The symbol is absent
         in libkrun 1.x (which had an implicit console), so skip it there to
         stay compatible with both. */
      int32_t (*krun_add_virtio_console_default) (uint32_t ctx_id, int input_fd, int output_fd, int err_fd);

      krun_add_virtio_console_default = dlsym (handle, "krun_add_virtio_console_default");
      if (krun_add_virtio_console_default != NULL)
        {
          ret = krun_add_virtio_console_default (ctx_id, STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO);
          if (UNLIKELY (ret < 0))
            error (EXIT_FAILURE, -ret, "could not add the default virtio-console");
        }
    }

  ret = libkrun_configure_vm (ctx_id, handle, kconf, container, &err);
  if (UNLIKELY (ret))
    {
      int errcode = crun_error_get_errno (&err);
      libcrun_error_t *tmp_err = &err;
      libcrun_error_write_warning_and_release (NULL, &tmp_err);
      error (EXIT_FAILURE, errcode, "could not configure krun vm");
    }

  /* Configure the virtiofs cache policy, if requested.  "always" performs
     considerably better, but the guest can see stale file contents if files
     are also modified from the host side.  */
  {
    const char *cache = find_annotation (container, "krun.virtiofs_cache");

    if (cache == NULL && kconf->config_tree != NULL)
      {
        json_object *val = json_object_object_get (kconf->config_tree, "virtiofs_cache");
        if (val != NULL && json_object_is_type (val, json_type_string))
          cache = json_object_get_string (val);
      }

    if (cache != NULL)
      {
        if (strcmp (cache, "never") != 0 && strcmp (cache, "auto") != 0 && strcmp (cache, "always") != 0)
          error (EXIT_FAILURE, 0, "invalid krun.virtiofs_cache value `%s`, expected `never`, `auto` or `always`", cache);
        setenv ("KRUN_VIRTIOFS_CACHE", cache, 1);
      }

    /* Writeback caching considerably improves the throughput of small
       writes; the host observes them slightly later.  */
    if (libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.virtiofs_writeback", "virtiofs_writeback") > 0)
      setenv ("KRUN_VIRTIOFS_WRITEBACK", "1", 1);

    /* DAX maps the host page cache directly into the guest, greatly speeding
       up mmap-heavy and cold workloads (executable loading, shell startup)
       at the cost of a shared-memory window sized by virtiofs_shm_size.  */
    if (libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.virtiofs_dax", "virtiofs_dax") > 0)
      setenv ("KRUN_VIRTIOFS_DAX", "1", 1);


    /* How long the guest may cache file attributes and directory entries.
       Larger values reduce metadata round trips; changes made from the host
       side can take up to this long to become visible in the microVM.  */
    {
      int timeout = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.virtiofs_timeout", "virtiofs_timeout");

      if (timeout >= 0)
        {
          char timeout_str[16];

          snprintf (timeout_str, sizeof (timeout_str), "%d", timeout);
          setenv ("KRUN_VIRTIOFS_TIMEOUT", timeout_str, 1);
        }
    }
  }

  json_object_put (kconf->config_doc);

  if (! kconf->awsnitro && kconf->kvm_fd >= 0)
    {
      char kvm_fd_str[16];

      snprintf (kvm_fd_str, sizeof (kvm_fd_str), "%d", kconf->kvm_fd);
      setenv ("KRUN_KVM_FD", kvm_fd_str, 1);
    }

  ret = krun_start_enter (ctx_id);
  if (UNLIKELY (ret < 0))
    error (EXIT_FAILURE, -ret, "could not start krun");

  return ret;
}

extern char **environ;

static int
exec_read_full (int fd, void *buf, size_t len)
{
  size_t done = 0;

  while (done < len)
    {
      ssize_t n = TEMP_FAILURE_RETRY (read (fd, (char *) buf + done, len - done));
      if (n == 0)
        return -1;
      if (n < 0)
        {
          struct pollfd pfd;

          if (errno != EAGAIN)
            return -1;

          /* The fd can be non-blocking; wait until more data arrives.  */
          pfd.fd = fd;
          pfd.events = POLLIN;
          if (TEMP_FAILURE_RETRY (poll (&pfd, 1, -1)) < 0)
            return -1;
          continue;
        }
      done += n;
    }
  return 0;
}

static int
exec_write_full (int fd, const void *buf, size_t len)
{
  size_t done = 0;

  while (done < len)
    {
      ssize_t n = write (fd, (const char *) buf + done, len - done);
      if (n < 0)
        {
          if (errno == EINTR || errno == EAGAIN)
            continue;
          return -1;
        }
      done += n;
    }
  return 0;
}

static int
exec_send_frame (int fd, unsigned char type, const void *buf, uint32_t len)
{
  unsigned char hdr[5];

  hdr[0] = type;
  hdr[1] = len & 0xff;
  hdr[2] = (len >> 8) & 0xff;
  hdr[3] = (len >> 16) & 0xff;
  hdr[4] = (len >> 24) & 0xff;

  if (exec_write_full (fd, hdr, sizeof (hdr)) < 0)
    return -1;
  if (len && exec_write_full (fd, buf, len) < 0)
    return -1;
  return 0;
}

static int
exec_recv_frame_header (int fd, unsigned char *type, uint32_t *len)
{
  unsigned char hdr[5];

  if (exec_read_full (fd, hdr, sizeof (hdr)) < 0)
    return -1;

  *type = hdr[0];
  *len = (uint32_t) hdr[1] | ((uint32_t) hdr[2] << 8) | ((uint32_t) hdr[3] << 16) | ((uint32_t) hdr[4] << 24);

  if (*len > EXEC_MAX_PAYLOAD)
    return -1;
  return 0;
}

/* Connect to the exec server socket and wait for its hello frame.  The
 * microVM might still be booting, so retry until the timeout expires.
 * Returns the connected socket, or exits on failure.
 */
static int
exec_connect_server (void)
{
  struct sockaddr_un addr;
  time_t deadline = time (NULL) + KRUN_EXEC_CONNECT_TIMEOUT_SEC;

  memset (&addr, 0, sizeof (addr));
  addr.sun_family = AF_UNIX;
  strncpy (addr.sun_path, KRUN_EXEC_SOCK_FILE, sizeof (addr.sun_path) - 1);

  for (;;)
    {
      struct pollfd pfd;
      unsigned char type;
      uint32_t len;
      int ret;
      int fd;

      fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
      if (UNLIKELY (fd < 0))
        error (EXIT_FAILURE, errno, "create exec socket");

      ret = connect (fd, (struct sockaddr *) &addr, sizeof (addr));
      if (ret == 0)
        {
          /* Wait for the hello frame from the exec server.  If the
           * connection is closed instead, the server inside the VM is
           * not (yet) listening on the vsock port.  */
          pfd.fd = fd;
          pfd.events = POLLIN;
          ret = poll (&pfd, 1, 1000);
          if (ret > 0 && exec_recv_frame_header (fd, &type, &len) == 0
              && type == EXEC_FRAME_HELLO && len == 0)
            return fd;
        }
      else if (errno != ENOENT && errno != ECONNREFUSED && errno != EAGAIN
               && errno != EINTR && errno != EACCES)
        error (EXIT_FAILURE, errno, "connect to `%s`", KRUN_EXEC_SOCK_FILE);

      close (fd);

      if (time (NULL) >= deadline)
        error (EXIT_FAILURE, 0, "timeout waiting for the exec server in the microVM; was the container started with the `krun.exec_server` annotation?");

      usleep (100 * 1000);
    }
}

static char *
exec_build_request (const char *pathname, char *const argv[],
                    runtime_spec_schema_config_schema_process *process)
{
  cleanup_free char *cwd = NULL;
  json_object *root, *args, *env;
  const char *str;
  char *ret;
  size_t i;

  root = json_object_new_object ();
  if (root == NULL)
    return NULL;

  args = json_object_new_array ();
  for (i = 0; argv[i]; i++)
    json_object_array_add (args, json_object_new_string (argv[i]));
  json_object_object_add (root, "args", args);

  /* The process environment was already applied to the current process,
     so it also accounts for merged and default variables.  */
  env = json_object_new_array ();
  for (i = 0; environ[i]; i++)
    json_object_array_add (env, json_object_new_string (environ[i]));
  json_object_object_add (root, "env", env);

  if (pathname)
    json_object_object_add (root, "path", json_object_new_string (pathname));

  /* Prefer the cwd requested in the OCI process spec.  With a block-device
     guest root, crun may not have been able to chdir into it host-side (the
     directory lives in the guest, not crun's rootfs view), so getcwd() would
     not reflect it; the guest exec server chdirs there itself.  Fall back to
     the current directory when the spec does not set one.  */
  if (process->cwd != NULL && process->cwd[0] != '\0')
    json_object_object_add (root, "cwd", json_object_new_string (process->cwd));
  else
    {
      cwd = getcwd (NULL, 0);
      if (cwd)
        json_object_object_add (root, "cwd", json_object_new_string (cwd));
    }

  json_object_object_add (root, "terminal", json_object_new_boolean (process->terminal));

  if (process->user)
    {
      json_object_object_add (root, "uid", json_object_new_int64 (process->user->uid));
      json_object_object_add (root, "gid", json_object_new_int64 (process->user->gid));

      if (process->user->additional_gids_len > 0)
        {
          json_object *gids = json_object_new_array ();

          for (i = 0; i < process->user->additional_gids_len; i++)
            json_object_array_add (gids, json_object_new_int64 (process->user->additional_gids[i]));
          json_object_object_add (root, "additional_gids", gids);
        }

      if (process->user->umask_present)
        json_object_object_add (root, "umask", json_object_new_int64 (process->user->umask));
    }
  else
    {
      json_object_object_add (root, "uid", json_object_new_int64 (getuid ()));
      json_object_object_add (root, "gid", json_object_new_int64 (getgid ()));
    }

  if (process->terminal)
    {
      struct winsize ws;

      /* Pass the initial window size with the request, so it is already
         set when the new process starts.  */
      if (ioctl (STDIN_FILENO, TIOCGWINSZ, &ws) == 0)
        {
          json_object_object_add (root, "rows", json_object_new_int64 (ws.ws_row));
          json_object_object_add (root, "cols", json_object_new_int64 (ws.ws_col));
        }
    }

  str = json_object_to_json_string_ext (root, JSON_C_TO_STRING_PLAIN);
  ret = str ? xstrdup (str) : NULL;
  json_object_put (root);

  return ret;
}

static int exec_sig_pipe_w = -1;

static void
exec_sig_handler (int sig)
{
  unsigned char b = (unsigned char) sig;

  if (exec_sig_pipe_w >= 0)
    if (write (exec_sig_pipe_w, &b, 1) < 0)
      {
        /* Nothing we can do about it.  */
      }
}

/* Frames queued for the exec server that could not be written yet.  Stdin
 * is only read while the queue is empty, so it stays small: at most one
 * stdin frame plus a few control frames.
 */
struct exec_out_queue
{
  unsigned char buf[EXEC_IO_BUF_SIZE + 512];
  size_t len;
  size_t off;
  bool broken;
};

static void
exec_queue_frame (struct exec_out_queue *q, unsigned char type, const void *data, uint32_t len)
{
  if (q->broken)
    return;

  if (q->off > 0)
    {
      memmove (q->buf, q->buf + q->off, q->len);
      q->off = 0;
    }

  /* Should never happen: stdin, the only large payload, is read only when
   * the queue is empty.  Drop the frame instead of overflowing.  */
  if (5 + (size_t) len > sizeof (q->buf) - q->len)
    return;

  q->buf[q->len++] = type;
  q->buf[q->len++] = len & 0xff;
  q->buf[q->len++] = (len >> 8) & 0xff;
  q->buf[q->len++] = (len >> 16) & 0xff;
  q->buf[q->len++] = (len >> 24) & 0xff;
  if (len)
    {
      memcpy (q->buf + q->len, data, len);
      q->len += len;
    }
}

/* Write as much of the queue as the (non-blocking) socket accepts.  If the
 * peer is gone, mark the queue as broken instead of failing: the exec
 * server might still deliver the exit code that is already in flight.
 */
static void
exec_flush_queue (struct exec_out_queue *q, int sock)
{
  while (q->len > 0 && ! q->broken)
    {
      ssize_t n = write (sock, q->buf + q->off, q->len);

      if (n < 0)
        {
          if (errno == EINTR)
            continue;
          if (errno == EAGAIN)
            return;
          q->broken = true;
          q->len = 0;
          q->off = 0;
          return;
        }

      q->off += n;
      q->len -= n;
    }

  if (q->len == 0)
    q->off = 0;
}

static void
exec_queue_winsize (struct exec_out_queue *q)
{
  unsigned char buf[4];
  struct winsize ws;

  if (ioctl (STDIN_FILENO, TIOCGWINSZ, &ws) < 0)
    return;

  buf[0] = ws.ws_row & 0xff;
  buf[1] = (ws.ws_row >> 8) & 0xff;
  buf[2] = ws.ws_col & 0xff;
  buf[3] = (ws.ws_col >> 8) & 0xff;

  exec_queue_frame (q, EXEC_FRAME_WINSIZE, buf, sizeof (buf));
}

/* Proxy stdio between the current process and the exec server, then exit
 * with the exit code of the remote process.  Never returns.
 */
static void
exec_proxy (int sock, bool terminal)
{
  const int fwd_signals[] = { SIGTERM, SIGINT, SIGQUIT, SIGHUP, SIGUSR1, SIGUSR2 };
  char buf[EXEC_IO_BUF_SIZE];
  struct exec_out_queue outq = { .len = 0, .off = 0, .broken = false };
  struct sigaction sa;
  int sig_pipe[2];
  bool stdin_open = true;
  size_t i;
  int ret;

  if (pipe2 (sig_pipe, O_CLOEXEC) < 0)
    error (EXIT_FAILURE, errno, "create signal pipe");
  exec_sig_pipe_w = sig_pipe[1];

  memset (&sa, 0, sizeof (sa));
  sa.sa_handler = exec_sig_handler;
  for (i = 0; i < sizeof (fwd_signals) / sizeof (fwd_signals[0]); i++)
    sigaction (fwd_signals[i], &sa, NULL);
  if (terminal)
    sigaction (SIGWINCH, &sa, NULL);

  signal (SIGPIPE, SIG_IGN);

  /* Writes to the exec server must not block, or the proxy could miss an
   * exit notification while the microVM is not consuming stdin.  Reads
   * handle EAGAIN by polling (see exec_read_full).  */
  ret = fcntl (sock, F_GETFL);
  if (ret >= 0)
    fcntl (sock, F_SETFL, ret | O_NONBLOCK);

  if (terminal)
    {
      struct termios tio;

      /* The remote pty inside the VM has the line discipline; put the
       * local one in raw mode so input and output pass through
       * unmodified.  There is no need to restore it: the local pty was
       * created for this exec session and dies with it.  */
      if (tcgetattr (STDIN_FILENO, &tio) == 0)
        {
          cfmakeraw (&tio);
          tcsetattr (STDIN_FILENO, TCSANOW, &tio);
        }
    }

  for (;;)
    {
      struct pollfd pfds[3];
      int nfds = 0;
      int stdin_idx = -1, sock_idx = -1, sig_idx = -1;

      pfds[nfds].fd = sock;
      pfds[nfds].events = POLLIN | (outq.len > 0 ? POLLOUT : 0);
      sock_idx = nfds++;

      pfds[nfds].fd = sig_pipe[0];
      pfds[nfds].events = POLLIN;
      sig_idx = nfds++;

      /* Take more stdin only once the previous frame was flushed, so the
       * microVM applies backpressure instead of the queue growing.  */
      if (stdin_open && outq.len == 0 && ! outq.broken)
        {
          pfds[nfds].fd = STDIN_FILENO;
          pfds[nfds].events = POLLIN;
          stdin_idx = nfds++;
        }

      ret = poll (pfds, nfds, -1);
      if (ret < 0)
        {
          if (errno == EINTR)
            continue;
          error (EXIT_FAILURE, errno, "poll");
        }

      if (pfds[sock_idx].revents & POLLOUT)
        exec_flush_queue (&outq, sock);

      if (sig_idx >= 0 && (pfds[sig_idx].revents & POLLIN))
        {
          unsigned char sig;

          if (exec_read_full (sig_pipe[0], &sig, 1) == 0)
            {
              if (sig == SIGWINCH)
                exec_queue_winsize (&outq);
              else
                {
                  unsigned char sig_buf[4] = { sig, 0, 0, 0 };
                  exec_queue_frame (&outq, EXEC_FRAME_SIGNAL, sig_buf, sizeof (sig_buf));
                }
              exec_flush_queue (&outq, sock);
            }
        }

      if (stdin_idx >= 0 && (pfds[stdin_idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)))
        {
          ssize_t n = -1;

          if ((pfds[stdin_idx].revents & POLLNVAL) == 0)
            n = TEMP_FAILURE_RETRY (read (STDIN_FILENO, buf, sizeof (buf)));

          if (n > 0)
            exec_queue_frame (&outq, EXEC_FRAME_STDIN, buf, n);
          else
            {
              /* A pty returns EIO when the peer is gone; treat any
               * error as EOF.  */
              exec_queue_frame (&outq, EXEC_FRAME_STDIN_EOF, NULL, 0);
              stdin_open = false;
            }
          exec_flush_queue (&outq, sock);
        }

      if (pfds[sock_idx].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))
        {
          unsigned char type;
          uint32_t len;

          if (exec_recv_frame_header (sock, &type, &len) < 0)
            error (EXIT_FAILURE, 0, "lost connection to the exec server");

          switch (type)
            {
            case EXEC_FRAME_STDOUT:
            case EXEC_FRAME_STDERR:
              {
                int out_fd = type == EXEC_FRAME_STDOUT ? STDOUT_FILENO : STDERR_FILENO;

                while (len > 0)
                  {
                    uint32_t chunk = len > sizeof (buf) ? sizeof (buf) : len;

                    if (exec_read_full (sock, buf, chunk) < 0)
                      error (EXIT_FAILURE, 0, "lost connection to the exec server");
                    if (exec_write_full (out_fd, buf, chunk) < 0)
                      error (EXIT_FAILURE, errno, "write to stdio");
                    len -= chunk;
                  }
              }
              break;

            case EXEC_FRAME_EXIT:
              {
                unsigned char code_buf[4];
                int code = 255;

                if (len == sizeof (code_buf) && exec_read_full (sock, code_buf, sizeof (code_buf)) == 0)
                  code = code_buf[0] | (code_buf[1] << 8) | (code_buf[2] << 16) | (code_buf[3] << 24);

                exit (code & 0xff);
              }

            case EXEC_FRAME_ERROR:
              {
                cleanup_free char *msg = xmalloc (len + 1);

                if (exec_read_full (sock, msg, len) < 0)
                  error (EXIT_FAILURE, 0, "lost connection to the exec server");
                msg[len] = '\0';
                error (EXIT_FAILURE, 0, "exec server: %s", msg);
              }

            default:
              /* Unknown frame, drain its payload.  */
              while (len > 0)
                {
                  uint32_t chunk = len > sizeof (buf) ? sizeof (buf) : len;

                  if (exec_read_full (sock, buf, chunk) < 0)
                    error (EXIT_FAILURE, 0, "lost connection to the exec server");
                  len -= chunk;
                }
              break;
            }
        }
    }
}

/* Return a positive value if the exec server is enabled for the container,
 * checking the "krun.exec_server" annotation and the krun_vm.json
 * configuration file.
 */
static int
libkrun_exec_server_enabled (libcrun_container_t *container)
{
  cleanup_free char *config = NULL;
  json_object *config_tree = NULL;
  cleanup_close int fd = -1;
  libcrun_error_t err = NULL;
  int enabled;
  int ret;

  /* This runs after joining the container namespaces, so the vm config
   * file, if present, is at the root of the file system.  */
  fd = open (KRUN_VM_FILE, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd >= 0)
    {
      ret = read_all_fd (fd, KRUN_VM_FILE, &config, NULL, &err);
      if (UNLIKELY (ret < 0))
        crun_error_release (&err);
      else
        {
          ret = parse_json_file (&config_tree, config, NULL, &err);
          if (UNLIKELY (ret < 0))
            crun_error_release (&err);
        }
    }

  enabled = libkrun_parse_resource_configuration (config_tree, container, "krun.exec_server", "exec_server");

  if (config_tree)
    json_object_put (config_tree);

  return enabled;
}

static int
libkrun_exec_func (void *cookie arg_unused, libcrun_container_t *container, const char *pathname,
                   char *const argv[], runtime_spec_schema_config_schema_process *process)
{
  int sock;
  cleanup_free char *request = NULL;

  if (libkrun_exec_server_enabled (container) <= 0)
    error (EXIT_FAILURE, 0, "exec is not supported with the krun handler unless the container is created with the `krun.exec_server` annotation set to `1`");

  request = exec_build_request (pathname, argv, process);
  if (UNLIKELY (request == NULL))
    error (EXIT_FAILURE, 0, "could not build the exec request");

  sock = exec_connect_server ();

  if (exec_send_frame (sock, EXEC_FRAME_REQUEST, request, strlen (request)) < 0)
    error (EXIT_FAILURE, 0, "lost connection to the exec server");

  exec_proxy (sock, process->terminal);

  /* Not reached.  */
  return -1;
}

static int
libkrun_spawn_passt (struct krun_config *kconf, bool forward_all)
{
  char *passt_argv[10];
  char fd_as_str[16];
  int argv_idx;
  pid_t pid;
  int status;
  int null;
  int ret;

  ret = socketpair (AF_UNIX, SOCK_STREAM, 0, kconf->passt_fds);
  if (UNLIKELY (ret < 0))
    return ret;
  snprintf (fd_as_str, sizeof (fd_as_str), "%d", kconf->passt_fds[PASST_FD_CHILD]);

  argv_idx = 0;
  passt_argv[argv_idx++] = (char *) "passt";

  if (forward_all)
    {
      passt_argv[argv_idx++] = (char *) "-t";
      passt_argv[argv_idx++] = (char *) "all";
    }

  if (! kconf->has_awsnitro)
    {
      if (forward_all)
        {
          passt_argv[argv_idx++] = (char *) "-u";
          passt_argv[argv_idx++] = (char *) "all";
        }
      passt_argv[argv_idx++] = (char *) "--no-dhcp-dns";
    }

  /* Set --no-map-gw. If the gateway for the network is also the DNS server
   * we won't be able to query the DNS server without --no-map-gw.
   * See discussion in https://github.com/containers/crun/pull/2099
   */
  passt_argv[argv_idx++] = (char *) "--no-map-gw";

  passt_argv[argv_idx++] = (char *) "--fd";
  passt_argv[argv_idx++] = fd_as_str;
  passt_argv[argv_idx] = NULL;

  pid = fork ();
  if (pid < 0)
    {
      close (kconf->passt_fds[PASST_FD_PARENT]);
      close (kconf->passt_fds[PASST_FD_CHILD]);
      return pid;
    }
  else if (pid == 0)
    {
      struct rlimit rl;

      close (kconf->passt_fds[PASST_FD_PARENT]);

      /* Forwarding all ports requires a socket per port, make as many file
         descriptors as possible available to passt.  */
      if (getrlimit (RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max)
        {
          rl.rlim_cur = rl.rlim_max;
          setrlimit (RLIMIT_NOFILE, &rl);
        }

      null = open ("/dev/null", O_WRONLY);
      if (null == -1)
        _exit (EXIT_FAILURE);

      // Redirect passt's stdout and stderr to /dev/null, as closing them here
      // instead will cause passt to exit with an error.
      dup2 (null, STDOUT_FILENO);
      if (getenv ("KRUN_PASST_STDERR") == NULL)
        dup2 (null, STDERR_FILENO);
      close (null);

      execvp ("passt", passt_argv);
      // Only reachable on error.
      dprintf (2, "krun: could not execute passt: %s\n", strerror (errno));
      _exit (EXIT_FAILURE);
    }

  close (kconf->passt_fds[PASST_FD_CHILD]);

  // Wait for passt to daemonize itself.
  waitpid (pid, &status, 0);
  if (! (WIFEXITED (status)) || WEXITSTATUS (status) != 0)
    {
      close (kconf->passt_fds[PASST_FD_PARENT]);
      return -1;
    }

  return 0;
}

/* The passt launcher process.  Never returns.

   passt cannot be spawned at configure time: with a custom user namespace
   mapping the container network namespace is only set up by the engine
   between "create" and "start", and passt fails if it finds no usable
   interface.  It also cannot be spawned at start time from the container
   process, which by then has pivoted into a rootfs that does not contain
   the passt binary.  Instead, this launcher is forked at configure time and
   keeps the original mount namespace; at start time it is told to spawn
   passt and sends back the network socket.  */
static void __attribute__ ((noreturn))
libkrun_passt_launcher (struct krun_config *kconf, int control_fd)
{
  libcrun_error_t err = NULL;
  char cmd = 0;
  int ret;

  /* Detach from the container mount namespace, so the pivot_root done
     later by the container process doesn't take away the host file system
     view (and the passt binary with it).  */
  if (unshare (CLONE_NEWNS) < 0)
    {
      dprintf (2, "krun: passt launcher: unshare: %s\n", strerror (errno));
      _exit (EXIT_FAILURE);
    }

  /* Stop any mount propagation, or the container umounts and pivot_root
     would also strip this copy of the mount tree.  */
  if (mount (NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
    {
      dprintf (2, "krun: passt launcher: could not make mounts private: %s\n", strerror (errno));
      _exit (EXIT_FAILURE);
    }

  /* Tell the parent the mount namespace was detached: it must not
     proceed to pivot_root before that.  */
  ret = TEMP_FAILURE_RETRY (write (control_fd, "R", 1));
  if (ret != 1)
    _exit (EXIT_FAILURE);

  /* Wait for the start signal.  */
  ret = TEMP_FAILURE_RETRY (read (control_fd, &cmd, 1));
  if (ret != 1 || cmd != 'G')
    _exit (EXIT_FAILURE);

  ret = libkrun_spawn_passt (kconf, true);
  if (ret < 0)
    {
      /* Forwarding all ports needs a file descriptor per port, which can
         exceed RLIMIT_NOFILE.  Fall back to no inbound forwarding: outbound
         traffic and the guest's own loopback still work.  */
      dprintf (2, "krun: passt could not forward all ports (is RLIMIT_NOFILE too low?), retrying without inbound port forwarding\n");

      ret = libkrun_spawn_passt (kconf, false);
      if (ret < 0)
        _exit (EXIT_FAILURE);
    }

  ret = send_fd_to_socket (control_fd, kconf->passt_fds[PASST_FD_PARENT], &err);
  if (UNLIKELY (ret < 0))
    {
      crun_error_release (&err);
      _exit (EXIT_FAILURE);
    }

  _exit (EXIT_SUCCESS);
}

/* Fork the passt launcher, which spawns passt when the container is
   started (see libkrun_start_passt).  */
static int
libkrun_prepare_passt (void *cookie, libcrun_container_t *container, libcrun_error_t *err)
{
  struct krun_config *kconf = (struct krun_config *) cookie;
  int control_fds[2];
  int use_passt;
  pid_t pid;
  int ret;

  use_passt = libkrun_parse_resource_configuration (kconf->config_tree, container, "krun.use_passt", "use_passt");
  if (use_passt > 0)
    kconf->use_passt = 1;
  else
    return 0;

  ret = socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, control_fds);
  if (UNLIKELY (ret < 0))
    return crun_make_error (err, errno, "socketpair");

  pid = fork ();
  if (UNLIKELY (pid < 0))
    {
      close (control_fds[0]);
      close (control_fds[1]);
      return crun_make_error (err, errno, "fork passt launcher");
    }

  if (pid == 0)
    {
      close (control_fds[0]);
      libkrun_passt_launcher (kconf, control_fds[1]);
    }

  close (control_fds[1]);
  kconf->passt_launcher_fd = control_fds[0];
  kconf->passt_launcher_pid = pid;

  /* Wait until the launcher detached from the mount namespace: from this
     point on it is unaffected by the upcoming pivot_root.  */
  {
    char status = 0;

    ret = TEMP_FAILURE_RETRY (read (kconf->passt_launcher_fd, &status, 1));
    if (UNLIKELY (ret != 1 || status != 'R'))
      return crun_make_error (err, 0, "the passt launcher could not be set up");
  }

  return 0;
}

static int
libkrun_start_passt (struct krun_config *kconf)
{
  libcrun_error_t err = NULL;
  int status;
  int ret;

  ret = TEMP_FAILURE_RETRY (write (kconf->passt_launcher_fd, "G", 1));
  if (UNLIKELY (ret != 1))
    return -1;

  ret = receive_fd_from_socket (kconf->passt_launcher_fd, &err);
  if (UNLIKELY (ret < 0))
    {
      crun_error_release (&err);
      TEMP_FAILURE_RETRY (waitpid (kconf->passt_launcher_pid, &status, 0));
      return -1;
    }
  kconf->passt_fds[PASST_FD_PARENT] = ret;

  TEMP_FAILURE_RETRY (waitpid (kconf->passt_launcher_pid, &status, 0));

  close (kconf->passt_launcher_fd);
  kconf->passt_launcher_fd = -1;

  return 0;
}

/* libkrun_create_kvm_device: explicitly adds kvm device.  */
static int
libkrun_configure_container (void *cookie, enum handler_configure_phase phase,
                             libcrun_context_t *context, libcrun_container_t *container,
                             const char *rootfs, libcrun_error_t *err)
{
  int ret, rootfsfd;
  size_t i;
  struct krun_config *kconf = (struct krun_config *) cookie;
  struct device_s kvm_device = { "/dev/kvm", "c", 10, 232, 0666, 0, 0 };
  struct device_s sev_device = { "/dev/sev", "c", 10, 124, 0666, 0, 0 };
  struct device_s nitro_device = { "/dev/nitro_enclaves", "c", 10, 122, 0666, 0, 0 };
  cleanup_close int devfd = -1;
  cleanup_close int rootfsfd_cleanup = -1;
  runtime_spec_schema_config_schema *def = container->container_def;
  bool create_sev = false, create_awsnitro = false;
  bool is_user_ns;

  if (rootfs == NULL)
    rootfsfd = AT_FDCWD;
  else
    {
      rootfsfd = rootfsfd_cleanup = open (rootfs, O_PATH | O_CLOEXEC);
      if (UNLIKELY (rootfsfd < 0))
        return crun_make_error (err, errno, "open `%s`", rootfs);
    }

  if (phase == HANDLER_CONFIGURE_BEFORE_USERNS)
    {
      cleanup_free char *origin_config_path = NULL;
      cleanup_free char *state_dir = NULL;
      cleanup_free char *config = NULL;
      cleanup_close int fd = -1;
      size_t config_size;

      ret = libcrun_get_state_directory (&state_dir, context->state_root, context->id, err);
      if (UNLIKELY (ret < 0))
        return ret;

      ret = append_paths (&origin_config_path, err, state_dir, "config.json", NULL);
      if (UNLIKELY (ret < 0))
        return ret;

      ret = read_all_file (origin_config_path, &config, &config_size, err);
      if (UNLIKELY (ret < 0))
        return ret;

      /* CVE-2025-24965: the content below rootfs cannot be trusted because it is controlled by the user.  We
         must ensure the file is opened below the rootfs directory.  */
      fd = safe_openat (rootfsfd, rootfs, KRUN_CONFIG_FILE, WRITE_FILE_DEFAULT_FLAGS | O_NOFOLLOW, S_IRUSR | S_IRGRP | S_IROTH, err);
      if (UNLIKELY (fd < 0))
        return fd;

      ret = safe_write (fd, KRUN_CONFIG_FILE, config, config_size, err);
      if (UNLIKELY (ret < 0))
        return ret;

      ret = libkrun_read_vm_config (kconf, rootfsfd, rootfs, err);
      if (UNLIKELY (ret < 0))
        return ret;
    }

  if (phase != HANDLER_CONFIGURE_AFTER_MOUNTS)
    return 0;

  ret = libkrun_prepare_passt (cookie, container, err);
  if (UNLIKELY (ret < 0))
    return ret;

  /* Do nothing if /dev/kvm is already present in spec */
  for (i = 0; i < def->linux->devices_len; i++)
    {
      if (strcmp (def->linux->devices[i]->path, "/dev/kvm") == 0)
        return 0;
    }

  if (kconf->handle_sev != NULL)
    {
      create_sev = true;
      for (i = 0; i < def->linux->devices_len; i++)
        {
          if (strcmp (def->linux->devices[i]->path, "/dev/sev") == 0)
            {
              create_sev = false;
              break;
            }
        }
    }

  if (kconf->handle_awsnitro != NULL)
    {
      create_awsnitro = true;
      for (i = 0; i < def->linux->devices_len; i++)
        {
          if (strcmp (def->linux->devices[i]->path, "/dev/nitro_enclaves") == 0)
            {
              create_awsnitro = false;
              break;
            }
        }
    }

  devfd = safe_openat (rootfsfd, rootfs, "dev", O_PATH | O_DIRECTORY | O_CLOEXEC, 0, err);
  if (UNLIKELY (devfd < 0))
    return devfd;

  ret = check_running_in_user_namespace (err);
  if (UNLIKELY (ret < 0))
    return ret;
  is_user_ns = ret;

  if (kconf->has_kvm)
    {
      ret = libcrun_create_dev (container, devfd, -1, &kvm_device, is_user_ns, true, err);
      if (UNLIKELY (ret < 0))
        return ret;
    }

  if (create_sev)
    {
      ret = libcrun_create_dev (container, devfd, -1, &sev_device, is_user_ns, true, err);
      if (UNLIKELY (ret < 0))
        {
          ret = dlclose (kconf->handle_sev);
          if (UNLIKELY (ret < 0))
            return ret;
          kconf->handle_sev = NULL;
        }
    }

  if (create_awsnitro)
    {
      ret = libcrun_create_dev (container, devfd, -1, &nitro_device, is_user_ns, true, err);
      if (UNLIKELY (ret < 0))
        {
          ret = dlclose (kconf->handle_awsnitro);
          if (UNLIKELY (ret < 0))
            return ret;
          kconf->handle_awsnitro = NULL;
        }
    }

  return 0;
}

/* Open the first available soname from a NULL-terminated candidate list.
   libkrun's soname tracks its major version, so newer releases are tried
   first with a fall back to the older ones.  */
static void *
libkrun_dlopen (const char *const *candidates)
{
  for (; *candidates != NULL; candidates++)
    {
      void *handle = dlopen (*candidates, RTLD_NOW);
      if (handle != NULL)
        return handle;
    }
  return NULL;
}

static int
libkrun_load (void **cookie, libcrun_error_t *err)
{
  int32_t ret;
  struct krun_config *kconf;
  const char *const libkrun_so[] = { "libkrun.so.2", "libkrun.so.1", NULL };
  const char *const libkrun_sev_so[] = { "libkrun-sev.so.2", "libkrun-sev.so.1", NULL };
  const char *const libkrun_awsnitro_so[] = { "libkrun-awsnitro.so.2", "libkrun-awsnitro.so.1", NULL };

  kconf = malloc (sizeof (struct krun_config));
  if (kconf == NULL)
    return crun_make_error (err, 0, "could not allocate memory for krun_config");
  memset (kconf, 0, sizeof (struct krun_config));
  kconf->passt_launcher_fd = -1;

  /* Open /dev/kvm while still outside the container namespaces: with a
     custom user namespace mapping the container user might not be able to
     open it (e.g. it is only accessible through an ACL for the host user).
     The descriptor is handed over to libkrun when the microVM starts.  */
  kconf->kvm_fd = open ("/dev/kvm", O_RDWR | O_CLOEXEC);

  kconf->handle = libkrun_dlopen (libkrun_so);
  kconf->handle_sev = libkrun_dlopen (libkrun_sev_so);
  kconf->handle_awsnitro = libkrun_dlopen (libkrun_awsnitro_so);

  if (kconf->handle == NULL && kconf->handle_sev == NULL && kconf->handle_awsnitro == NULL)
    {
      free (kconf);
      return crun_make_error (err, 0, "failed to open `%s`, `%s`, and `%s` for krun_config: %s", libkrun_so[0], libkrun_sev_so[0], libkrun_awsnitro_so[0], dlerror ());
    }

  kconf->sev = false;
  kconf->awsnitro = false;

  /* Newer versions of libkrun no longer link against libkrunfw and
     instead they open it when creating the context. This implies
     we need to call "krun_create_ctx" before switching namespaces
     or it won't be able to find the library bundling the kernel. */
  if (kconf->handle)
    {
      ret = libkrun_create_context (kconf->handle, err);
      if (UNLIKELY (ret < 0))
        goto error;
      kconf->ctx_id = ret;
    }

  if (kconf->handle_sev)
    {
      ret = libkrun_create_context (kconf->handle_sev, err);
      if (UNLIKELY (ret < 0))
        goto error;
      kconf->ctx_id_sev = ret;
    }
  if (kconf->handle_awsnitro)
    {
      ret = libkrun_create_context (kconf->handle_awsnitro, err);
      if (UNLIKELY (ret < 0))
        goto error;
      kconf->ctx_id_awsnitro = ret;
    }

  *cookie = kconf;

  return 0;

error:
  if (kconf->handle)
    dlclose (kconf->handle);
  if (kconf->handle_sev)
    dlclose (kconf->handle_sev);
  if (kconf->handle_awsnitro)
    dlclose (kconf->handle_awsnitro);
  free (kconf);
  return ret;
}

static int
libkrun_unload (void *cookie, libcrun_error_t *err)
{
  int r;

  struct krun_config *kconf = (struct krun_config *) cookie;
  if (kconf != NULL)
    {
      if (kconf->kvm_fd >= 0)
        close (kconf->kvm_fd);
      if (kconf->handle != NULL)
        {
          r = dlclose (kconf->handle);
          if (UNLIKELY (r != 0))
            return crun_make_error (err, 0, "could not unload handle: `%s`", dlerror ());
        }
      if (kconf->handle_sev != NULL)
        {
          r = dlclose (kconf->handle_sev);
          if (UNLIKELY (r != 0))
            return crun_make_error (err, 0, "could not unload handle_sev: `%s`", dlerror ());
        }
      if (kconf->handle_awsnitro != NULL)
        {
          r = dlclose (kconf->handle_awsnitro);
          if (UNLIKELY (r != 0))
            return crun_make_error (err, 0, "could not unload handle_awsnitro: `%s`", dlerror ());
        }
      free (kconf);
    }
  return 0;
}

static runtime_spec_schema_defs_linux_device_cgroup *
make_oci_spec_dev (const char *type, dev_t device, bool allow, const char *access)
{
  runtime_spec_schema_defs_linux_device_cgroup *dev = xmalloc0 (sizeof (*dev));

  dev->allow = allow;
  dev->allow_present = 1;

  dev->type = xstrdup (type);

  dev->major = major (device);
  dev->major_present = 1;

  dev->minor = minor (device);
  dev->minor_present = 1;

  dev->access = xstrdup (access);

  return dev;
}

static int
libkrun_modify_oci_configuration (void *cookie arg_unused, libcrun_context_t *context arg_unused,
                                  runtime_spec_schema_config_schema *def,
                                  libcrun_error_t *err)
{
  const size_t device_size = sizeof (runtime_spec_schema_defs_linux_device_cgroup);
  struct krun_config *kconf = (struct krun_config *) cookie;
  struct stat st_kvm, st_sev, st_awsnitro;
  bool has_kvm = true, has_sev = true, has_awsnitro = true;
  size_t old_len, new_len;
  int ret;

  /* Always allow the /dev/kvm device.  */

  ret = stat ("/dev/kvm", &st_kvm);
  if (UNLIKELY (ret < 0))
    {
      if (errno != ENOENT)
        return crun_make_error (err, errno, "stat `/dev/kvm`");
      has_kvm = false;
    }

  ret = stat ("/dev/sev", &st_sev);
  if (UNLIKELY (ret < 0))
    {
      if (errno != ENOENT)
        return crun_make_error (err, errno, "stat `/dev/sev`");
      has_sev = false;
    }

  ret = stat ("/dev/nitro_enclaves", &st_awsnitro);
  if (UNLIKELY (ret < 0))
    {
      if (errno != ENOENT)
        return crun_make_error (err, errno, "stat `/dev/nitro_enclaves`");
      has_awsnitro = false;
    }

  kconf->has_kvm = has_kvm;
  kconf->has_awsnitro = has_awsnitro;

  if (! has_kvm && ! has_awsnitro)
    return 0;

  /* spec says these are optional, ensure they exist so we can add our devices */
  if (def->linux == NULL)
    def->linux = xmalloc0 (sizeof (runtime_spec_schema_config_linux));

  if (def->linux->resources == NULL)
    def->linux->resources = xmalloc0 (sizeof (runtime_spec_schema_config_linux_resources));

  old_len = def->linux->resources->devices_len;
  new_len = old_len;
  if (has_kvm)
    new_len += has_sev ? 2 : 1;
  if (has_awsnitro)
    new_len += 1;

  def->linux->resources->devices = xrealloc (def->linux->resources->devices, device_size * (new_len + 1));
  def->linux->resources->devices_len = new_len;

  if (has_kvm)
    {
      def->linux->resources->devices[old_len++] = make_oci_spec_dev ("a", st_kvm.st_rdev, true, "rwm");
      if (has_sev)
        def->linux->resources->devices[old_len++] = make_oci_spec_dev ("a", st_sev.st_rdev, true, "rwm");
    }

  if (has_awsnitro)
    def->linux->resources->devices[old_len++] = make_oci_spec_dev ("a", st_awsnitro.st_rdev, true, "rwm");

  return 0;
}

static int
libkrun_close_fds (void *cookie, libcrun_container_t *container, int preserve_fds, libcrun_error_t *err)
{
  struct krun_config *kconf = (struct krun_config *) cookie;
  int first_fd_to_close = preserve_fds + 3;
  int protect[2];
  size_t n = 0, j;
  int i;

  /* Descriptors that must survive until the microVM starts: the kvm device
     and the control socket of the passt launcher (passt itself is spawned
     after this point, its network socketpair does not exist yet).  */
  if (kconf->kvm_fd >= 0)
    protect[n++] = kconf->kvm_fd;
  if (kconf->use_passt && kconf->passt_launcher_fd >= 0)
    protect[n++] = kconf->passt_launcher_fd;

  if (n == 2 && protect[0] > protect[1])
    {
      int tmp = protect[0];
      protect[0] = protect[1];
      protect[1] = tmp;
    }

  for (j = 0; j < n; j++)
    {
      if (first_fd_to_close <= protect[j])
        {
          for (i = first_fd_to_close; i < protect[j]; i++)
            {
              // If we're closing proc_fd, make sure to invalidate it.
              if (i == container->proc_fd)
                container->proc_fd = -1;
              close (i);
            }

          first_fd_to_close = protect[j] + 1;
        }
    }

  return mark_or_close_fds_ge_than (container, first_fd_to_close, true, err);
}

struct custom_handler_s handler_libkrun = {
  .name = "krun",
  .alias = NULL,
  .feature_string = "LIBKRUN",
  .load = libkrun_load,
  .unload = libkrun_unload,
  .run_func = libkrun_exec,
  .exec_func = libkrun_exec_func,
  .configure_container = libkrun_configure_container,
  .modify_oci_configuration = libkrun_modify_oci_configuration,
  .close_fds = libkrun_close_fds,
};

#endif
