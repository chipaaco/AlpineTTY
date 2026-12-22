#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NDK_BIN="$(ls -d ~/Android/Sdk/ndk/*/toolchains/llvm/prebuilt/linux-x86_64/bin | tail -n 1)"
export AR="$NDK_BIN/llvm-ar"

WORK_DIR="/tmp/blink"
rm -rf "$WORK_DIR"
git clone --depth 1 https://github.com/jart/blink.git "$WORK_DIR"
cd "$WORK_DIR"

# Android NDK 30 (Clang 21 + Bionic) and untrusted_app seccomp/root emulation.
# Fake root credentials, no-op chown as root, keep guest chroot inside the VFS,
# and avoid host syscalls forbidden by Android's untrusted_app seccomp policy.
git apply - <<'BLINK_PATCH'
diff --git a/blink/hostfs.c b/blink/hostfs.c
index ae8a538..c77a8dd 100644
--- a/blink/hostfs.c
+++ b/blink/hostfs.c
@@ -656,6 +656,8 @@ int HostfsStat(struct VfsInfo *parent, const char *name, struct stat *st,
     st->st_ino =
         HostfsHash(st->st_dev, (const char *)&st->st_ino, sizeof(st->st_ino));
     st->st_dev = parent->dev;
+    st->st_uid = 0;
+    st->st_gid = 0;
   }
   return ret;
 }
@@ -673,6 +675,8 @@ int HostfsFstat(struct VfsInfo *info, struct stat *st) {
     st->st_ino =
         HostfsHash(st->st_dev, (const char *)&st->st_ino, sizeof(st->st_ino));
     st->st_dev = info->dev;
+    st->st_uid = 0;
+    st->st_gid = 0;
   }
   return ret;
 }
@@ -700,23 +704,18 @@ int HostfsFchmod(struct VfsInfo *info, mode_t mode) {
 
 int HostfsChown(struct VfsInfo *parent, const char *name, uid_t uid, gid_t gid,
                 int flags) {
-  int hostfd;
-  char hostname[VFS_PATH_MAX];
   VFS_LOGF("HostfsChown(%p, \"%s\", %d, %d)", parent, name, uid, gid);
-  if (HostfsGetOptimalDirFdName(parent, name, &hostfd, hostname) == -1) {
-    return -1;
-  }
-  return fchownat(hostfd, hostname, uid, gid, flags);
+  // Android untrusted_app cannot chown host files; pretend success.
+  return 0;
 }
 
 int HostfsFchown(struct VfsInfo *info, uid_t uid, gid_t gid) {
-  struct HostfsInfo *hostinfo;
   VFS_LOGF("HostfsFchown(%p, %d, %d)", info, uid, gid);
   if (info == NULL) {
     return efault();
   }
-  hostinfo = (struct HostfsInfo *)info->data;
-  return fchown(hostinfo->filefd, uid, gid);
+  // Android untrusted_app cannot chown host files; pretend success.
+  return 0;
 }
 
 int HostfsFtruncate(struct VfsInfo *info, off_t length) {
diff --git a/blink/jitdump.c b/blink/jitdump.c
index f1ea1ee..4674e52 100644
--- a/blink/jitdump.c
+++ b/blink/jitdump.c
@@ -157,14 +157,12 @@ static void OpenFiles(void) {
 }
 
 // names path after guest symbol. we share the system's symbol table,
-// which is extended under mmap_lock as files get mapped. we only try to
 // take that lock, since we might be called while it's held.
 static void NamePath(struct Machine *m, i64 virt, char *buf, size_t size) {
   long i;
   struct System *s = m->system;
   snprintf(buf, size, "%#" PRIx64, virt);
 #ifndef DISABLE_BACKTRACE
-  if (pthread_mutex_trylock(&s->mmap_lock))
     return;
   if (!s->dis) {
     g_jitdump.dis.notab = true;
@@ -179,7 +177,6 @@ static void NamePath(struct Machine *m, i64 virt, char *buf, size_t size) {
                virt - s->dis->syms.p[i].addr);
     }
   }
-  pthread_mutex_unlock(&s->mmap_lock);
 #endif
 }
 
diff --git a/blink/syscall.c b/blink/syscall.c
index 77bb45d..80a1a0d 100644
--- a/blink/syscall.c
+++ b/blink/syscall.c
@@ -3379,28 +3379,16 @@ static int XlatFchownatFlags(int x) {
 }
 
 static int SysFchown(struct Machine *m, i32 fildes, u32 uid, u32 gid) {
-  return VfsFchown(fildes, uid, gid);
+  // Android untrusted_app cannot chown host files; pretend success.
+  return 0;
 }
 
 static int SysFchownat(struct Machine *m, i32 dirfd, i64 pathaddr, u32 uid,
                        u32 gid, i32 flags) {
-  const char *path;
-  if (!(path = LoadStr(m, pathaddr)))
+  if (!LoadStr(m, pathaddr))
     return -1;
-#ifndef DISABLE_NONPOSIX
-  if (flags & AT_EMPTY_PATH_LINUX) {
-    flags &= AT_EMPTY_PATH_LINUX;
-    if (!*path) {
-      if (flags) {
-        LOGF("%s() flags %d not supported", "fchownat(AT_EMPTY_PATH)", flags);
-        return -1;
-      }
-      return SysFchown(m, dirfd, uid, gid);
-    }
-  }
-#endif
-  return VfsChown(GetDirFildes(dirfd), path, uid, gid,
-                  XlatFchownatFlags(flags));
+  // Android untrusted_app cannot chown host files; pretend success.
+  return 0;
 }
 
 static int SysChown(struct Machine *m, i64 pathaddr, u32 uid, u32 gid) {
@@ -5789,19 +5777,19 @@ static int SysGetppid(struct Machine *m) {
 }
 
 static int SysGetuid(struct Machine *m) {
-  return getuid();
+  return 0;
 }
 
 static int SysGetgid(struct Machine *m) {
-  return getgid();
+  return 0;
 }
 
 static int SysGeteuid(struct Machine *m) {
-  return geteuid();
+  return 0;
 }
 
 static int SysGetegid(struct Machine *m) {
-  return getegid();
+  return 0;
 }
 
 static i32 SysGetgroups(struct Machine *m, i32 size, i64 addr) {
@@ -5837,97 +5825,34 @@ static i32 SysGetgroups(struct Machine *m, i32 size, i64 addr) {
 }
 
 static i32 SysSetgroups(struct Machine *m, i32 size, i64 addr) {
-#ifdef HAVE_SETGROUPS
-  int i;
-  gid_t *group;
-  const u8 *group_linux;
-  if (!(group_linux = (const u8 *)SchlepR(m, addr, (size_t)size * 4)) ||
-      !(group = (gid_t *)AddToFreeList(m, malloc(size * sizeof(gid_t))))) {
-    return -1;
-  }
-  for (i = 0; i < size; ++i) {
-    group[i] = Read32(group_linux + (size_t)i * 4);
-  }
-  return setgroups(size, group);
-#else
-  return enosys();
-#endif
+  // Android untrusted_app forbids setgroups(); fake success as root.
+  return 0;
 }
 
 static i32 SysSetresuid(struct Machine *m,  //
                         u32 real,           //
                         u32 effective,      //
                         u32 saved) {
-#ifdef HAVE_SETRESUID
-  return setresuid(real, effective, saved);
-#elif defined(HAVE_SETREUID)
-  // we're going to assume "saved uids" don't exist if the platform
-  // doesn't provide the api for changing them. this lets us ignore
-  // complexity regarding how setruid() vs. setresuid() impact uids
-  return setreuid(real, effective);
-#else
-  if (real == -1 && effective == -1)
-    return 0;
-  if (real == -1)
-    return seteuid(effective);
-  if (real != effective)
-    return enosys();
-  return setuid(real);
-#endif
+  // Android untrusted_app forbids setresuid(); fake success as root.
+  return 0;
 }
 
 static i32 SysSetresgid(struct Machine *m,  //
                         u32 real,           //
                         u32 effective,      //
                         u32 saved) {
-#ifdef HAVE_SETRESGID
-  return setresgid(real, effective, saved);
-#elif defined(HAVE_SETREGID)
-  // we're going to assume "saved gids" don't exist if the platform
-  // doesn't provide the api for changing them. this lets us ignore
-  // complexity regarding how setrgid() vs. setresgid() impact gids
-  return setregid(real, effective);
-#else
-  if (real == -1 && effective == -1)
-    return 0;
-  if (real == -1)
-    return setegid(effective);
-  if (real != effective)
-    return enosys();
-  return setgid(real);
-#endif
+  // Android untrusted_app forbids setresgid(); fake success as root.
+  return 0;
 }
 
 static int SysSetreuid(struct Machine *m, u32 real, u32 effective) {
-#ifdef HAVE_SETRESUID
-  // If the real user ID is set (i.e., ruid is not -1) or the effective
-  // user ID is set to a value not equal to the previous real user ID,
-  // the saved set-user-ID will be set to the new effective user ID.
-  // ──Quoth the Linux Programmer's Manual § setreuid()
-  if (real != -1 || (effective != -1 && effective != getuid())) {
-    if (effective == -1)
-      effective = geteuid();
-    return setresuid(real, effective, effective);
-  } else {
-    return setresuid(real, effective, -1);
-  }
-#else
-  return SysSetresuid(m, real, effective, -1);
-#endif
+  // Android untrusted_app forbids setreuid(); fake success as root.
+  return 0;
 }
 
 static int SysSetregid(struct Machine *m, u32 real, u32 effective) {
-#ifdef HAVE_SETRESUID
-  if (real != -1 || (effective != -1 && effective != getgid())) {
-    if (effective == -1)
-      effective = getegid();
-    return setresgid(real, effective, effective);
-  } else {
-    return setresgid(real, effective, -1);
-  }
-#else
-  return SysSetresgid(m, real, effective, -1);
-#endif
+  // Android untrusted_app forbids setregid(); fake success as root.
+  return 0;
 }
 
 static i32 SysGetresuid(struct Machine *m,  //
@@ -5937,26 +5862,17 @@ static i32 SysGetresuid(struct Machine *m,  //
   u8 *real = 0;
   u8 *saved = 0;
   u8 *effective = 0;
-  uid_t uid, euid, suid;
   if ((realaddr && !(real = (u8 *)SchlepW(m, realaddr, 4))) ||
       (savedaddr && !(saved = (u8 *)SchlepW(m, savedaddr, 4))) ||
       (effectiveaddr && !(effective = (u8 *)SchlepW(m, effectiveaddr, 4)))) {
     return -1;
   }
-#ifdef HAVE_SETRESUID
-  if (getresuid(&uid, &euid, &suid) == -1)
-    return -1;
-#else
-  uid = getuid();
-  euid = geteuid();
-  suid = euid;
-#endif
   if (real)
-    Write32(real, uid);
+    Write32(real, 0);
   if (saved)
-    Write32(saved, suid);
+    Write32(saved, 0);
   if (effective)
-    Write32(effective, euid);
+    Write32(effective, 0);
   return 0;
 }
 
@@ -5967,26 +5883,17 @@ static i32 SysGetresgid(struct Machine *m,  //
   u8 *real = 0;
   u8 *saved = 0;
   u8 *effective = 0;
-  gid_t gid, egid, sgid;
   if ((realaddr && !(real = (u8 *)SchlepW(m, realaddr, 4))) ||
       (savedaddr && !(saved = (u8 *)SchlepW(m, savedaddr, 4))) ||
       (effectiveaddr && !(effective = (u8 *)SchlepW(m, effectiveaddr, 4)))) {
     return -1;
   }
-#ifdef HAVE_SETRESUID
-  if (getresgid(&gid, &egid, &sgid) == -1)
-    return -1;
-#else
-  gid = getgid();
-  egid = getegid();
-  sgid = egid;
-#endif
   if (real)
-    Write32(real, gid);
+    Write32(real, 0);
   if (saved)
-    Write32(saved, sgid);
+    Write32(saved, 0);
   if (effective)
-    Write32(effective, egid);
+    Write32(effective, 0);
   return 0;
 }
 
@@ -6003,11 +5910,21 @@ static int SysUmask(struct Machine *m, int mask) {
 }
 
 static int SysSetuid(struct Machine *m, int uid) {
-  return setuid(uid);
+  // Android untrusted_app forbids setuid(); fake success as root.
+  return 0;
 }
 
 static int SysSetgid(struct Machine *m, int gid) {
-  return setgid(gid);
+  // Android untrusted_app forbids setgid(); fake success as root.
+  return 0;
+}
+
+static int SysSetfsuid(struct Machine *m, int uid) {
+  return 0;
+}
+
+static int SysSetfsgid(struct Machine *m, int gid) {
+  return 0;
 }
 
 static int SysGetpgid(struct Machine *m, int pid) {
@@ -6406,6 +6323,8 @@ void OpSyscall(P) {
     SYSCALL(0, 0x06E, "getppid", SysGetppid, STRACE_GETPPID);
     SYSCALL(2, 0x071, "setreuid", SysSetreuid, STRACE_SETREUID);
     SYSCALL(2, 0x072, "setregid", SysSetregid, STRACE_SETREGID);
+    SYSCALL(1, 0x07A, "setfsuid", SysSetfsuid, STRACE_SETUID);
+    SYSCALL(1, 0x07B, "setfsgid", SysSetfsgid, STRACE_SETGID);
     SYSCALL(2, 0x082, "rt_sigsuspend", SysSigsuspend, STRACE_SIGSUSPEND);
     SYSCALL(2, 0x083, "sigaltstack", SysSigaltstack, STRACE_2);
     SYSCALL(3, 0x085, "mknod", SysMknod, STRACE_3);
diff --git a/blink/vfs.c b/blink/vfs.c
index 31a8685..e757a58 100644
--- a/blink/vfs.c
+++ b/blink/vfs.c
@@ -1,3 +1,4 @@
+#include <stdatomic.h>
 /*-*- mode:c;indent-tabs-mode:nil;c-basic-offset:2;tab-width:8;coding:utf-8 -*-│
 │ vi: set et ft=c ts=2 sts=2 sw=2 fenc=utf-8                               :vi │
 ╞══════════════════════════════════════════════════════════════════════════════╡
@@ -1263,45 +1264,15 @@ int VfsStat(int dirfd, const char *name, struct stat *st, int flags) {
 }
 
 int VfsChown(int dirfd, const char *name, uid_t uid, gid_t gid, int flags) {
-  struct VfsInfo *dir;
-  char newname[VFS_NAME_MAX];
-  int ret = 0;
   VFS_LOGF("VfsChown(%d, \"%s\", %d, %d, %d)", dirfd, name, uid, gid, flags);
-  if (name == NULL) {
-    return efault();
-  }
-  if (VfsHandleDirfdName(dirfd, name, &dir, newname) == -1) {
-    return -1;
-  }
-  if (!(flags & AT_SYMLINK_NOFOLLOW)) {
-    ret = VfsHandleDirfdSymlink(&dir, newname);
-  }
-  unassert(!VfsTraverseMount(&dir, newname));
-  if (ret != -1) {
-    if (dir->device->ops->Chown) {
-      ret = dir->device->ops->Chown(dir, newname, uid, gid, flags);
-    } else {
-      ret = eperm();
-    }
-  }
-  unassert(!VfsFreeInfo(dir));
-  return ret;
+  // Android untrusted_app cannot chown host files; pretend success.
+  return 0;
 }
 
 int VfsFchown(int fd, uid_t uid, gid_t gid) {
-  struct VfsInfo *info;
-  int ret;
   VFS_LOGF("VfsFchown(%d, %d, %d)", fd, uid, gid);
-  if (VfsGetFd(fd, &info) == -1) {
-    return -1;
-  }
-  if (info->device->ops->Fchown) {
-    ret = info->device->ops->Fchown(info, uid, gid);
-  } else {
-    ret = eperm();
-  }
-  unassert(!VfsFreeInfo(info));
-  return ret;
+  // Android untrusted_app cannot chown host files; pretend success.
+  return 0;
 }
 
 int VfsRename(int olddirfd, const char *oldname, int newdirfd,
BLINK_PATCH

build_arch() {
  local ABI="$1"
  local CLANG_TARGET="$2"

  echo "=== Compilando Blink para $ABI ($CLANG_TARGET) ==="
  export CC="$NDK_BIN/$CLANG_TARGET"

  make distclean || true
  ./configure \
    --enable-vfs \
    --disable-jit \
    CFLAGS="-O2 -Wno-int-conversion" \
    LDFLAGS="-lm"

  sed -i 's|-isystem tool/stdatomic||g' config.mk

  # En cross-compile hacia Bionic, los test binaries de ./configure no pueden
  # correr en el host Linux. Activamos explícitamente las capacidades de Bionic API 36+:
  for feat in \
    HAVE_FORK \
    HAVE_MAP_ANONYMOUS \
    HAVE_MAP_SHARED \
    HAVE_DUP3 \
    HAVE_PIPE2 \
    HAVE_WAIT4 \
    HAVE_INT128 \
    HAVE_PREADV \
    HAVE_MKFIFO \
    HAVE_MKFIFOAT \
    HAVE_WCWIDTH \
    HAVE_SYSINFO \
    HAVE_SCHED_H \
    HAVE_MEMCCPY \
    HAVE_SEEKDIR \
    HAVE_REALPATH \
    HAVE_FDATASYNC \
    HAVE_STRCHRNUL \
    HAVE_VASPRINTF \
    HAVE_GETRANDOM \
    HAVE_GETENTROPY \
    HAVE_DEV_URANDOM \
    HAVE_SYS_GETRANDOM \
    HAVE_SENDTO_ZERO \
    HAVE_SIOCGIFCONF \
    HAVE_F_GETOWN_EX \
    HAVE_SCHED_YIELD \
    HAVE_EPOLL_PWAIT1 \
    HAVE_EPOLL_PWAIT2 \
    HAVE_GETDOMAINNAME \
    HAVE_SCM_CREDENTIALS \
    HAVE_STRUCT_TIMEZONE \
    HAVE_SCHED_GETAFFINITY \
    HAVE_PTHREAD_PROCESS_SHARED \
    HAVE_SYS_MOUNT_H \
    HAVE_SCHED_GETCPU \
    HAVE_FMA \
    HAVE_FMAF; do
    sed -i "s@// #define ${feat}\b@#define ${feat}@" config.h
  done

  # These host calls are blocked by Android untrusted_app seccomp.
  sed -i -E 's@^#define (HAVE_SYNC|HAVE_SETREUID|HAVE_SETRESUID|HAVE_SETGROUPS|HAVE_CLOCK_SETTIME)\b@// #define \1@' config.h

  make MODE=rel -j"$(nproc)" o/rel/blink/blink

  local OUT_DIR="$PROJECT_DIR/app/src/main/jniLibs/$ABI"
  mkdir -p "$OUT_DIR"
  cp o/rel/blink/blink "$OUT_DIR/libblink.so"
  "$NDK_BIN/llvm-strip" "$OUT_DIR/libblink.so"
  ls -lh "$OUT_DIR/libblink.so"
}

build_arch "arm64-v8a" "aarch64-linux-android37-clang"
build_arch "x86_64"    "x86_64-linux-android37-clang"
