// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

static long __ftl_haiku_errno(int e) {
  unsigned u = (unsigned)e;
  if (!e) return 0;
  if (u - 0x80000000u < 16u) return __ftl_haiku_err_gen[u - 0x80000000u];
  if (u - 0x80006000u < 14u) return __ftl_haiku_err_stor[u - 0x80006000u];
  if (u - 0x80007000u < 63u) return __ftl_haiku_err_posix[u - 0x80007000u];
  if (u == 0x80001301u) return 14;
  if (u == 0x80001302u) return 8;
  if (u == 0x80001001u || u == 0x80001002u) return 3;
  return 5;
}
long __ftl_haiku_ret(long r) { return r != -1 ? r : -__ftl_haiku_errno(*__haiku__errnop()); }
static unsigned __ftl_haiku_bits(const struct __ftl_haiku_bit* t, unsigned v, int out) {
  unsigned r = 0;
  for (; t->linux_; t++)
    if (((out ? t->haiku : t->linux_) & v) == (out ? t->haiku : t->linux_)) r |= out ? t->linux_ : t->haiku;
  return r;
}
static int __ftl_haiku_map(const int (*t)[2], int v, int out) {
  for (; t[0][0] >= 0; t++)
    if (t[0][out] == v) return t[0][!out];
  return -1;
}
static int __ftl_haiku_sig(long s) { return s > 0 && s < 32 && __ftl_haiku_sigs[s] ? __ftl_haiku_sigs[s] : 255; }
static int __ftl_haiku_sig_out(int s) {
  for (int i = 1; i < 32; i++)
    if (__ftl_haiku_sigs[i] == s) return i;
  return 0;
}
static unsigned long __ftl_haiku_mask(unsigned long m) {
  unsigned long r = 0;
  for (int i = 1; i < 32; i++)
    if ((m >> (i - 1) & 1) && __ftl_haiku_sigs[i]) r |= 1UL << (__ftl_haiku_sigs[i] - 1);
  return r;
}
static unsigned long __ftl_haiku_mask_out(unsigned long m) {
  unsigned long r = 0;
  for (int i = 1; i < 32; i++)
    if (__ftl_haiku_sigs[i] && (m >> (__ftl_haiku_sigs[i] - 1) & 1)) r |= 1UL << (i - 1);
  return r;
}
#define __FTL_HAIKU_PATH 1200
static int __ftl_haiku_exe_path(char* buf, unsigned long cap) {
  char info[1104];
  int cookie = 0;
  while (__haiku__get_next_image_info(0, &cookie, info, sizeof info) == 0) {
    if (*(int*)(info + 4) == 1) {
      const char* name = info + 48;
      unsigned long n = strlen(name);
      if (n >= cap) n = cap - 1;
      memcpy(buf, name, n);
      buf[n] = 0;
      return 0;
    }
  }
  return -1;
}
static const char* __ftl_haiku_path(long path, char* buf) {
  const char* p = (const char*)path;
  if (!p || p[0] != '/') return p;
  if (!strcmp(p, "/proc/self/exe"))
    return __ftl_haiku_exe_path(buf, __FTL_HAIKU_PATH) ? p : buf;
  if (strncmp(p, "/dev/shm/", 9) || strchr(p + 9, '/') || strlen(p) > 1000) return p;
  memcpy(buf, "/tmp/ftlc-shm.", 14);
  memcpy(buf + 14, p + 9, strlen(p) - 8);
  return buf;
}

long __FTL_NR_openat(long d, long path, long flags, long mode, long, long) {
  char buf[__FTL_HAIKU_PATH];
  const char* p = __ftl_haiku_path(path, buf);
  if ((flags & 020200000) == 020200000) {
    unsigned long n = strlen(p), r = 0;
    if (n > 1000) return -36;
    if (p != buf) memcpy(buf, p, n);
    memcpy(buf + n, "/.ftl-tmp-", 10);
    __haiku_getentropy(&r, 8);
    for (int k = 0; k < 16; k++) buf[n + 10 + k] = "0123456789abcdef"[r >> (4 * k) & 15];
    buf[n + 26] = 0;
    int fd = __haiku_openat((int)d, buf, (int)__ftl_haiku_bits(__ftl_haiku_oflags, (unsigned)flags & ~020200000u, 0) | 0x300,
                            (unsigned)mode);
    if (fd >= 0) __haiku_unlinkat((int)d, buf, 0);
    return __ftl_haiku_ret(fd);
  }
  if (flags & 0200000) {
    if (flags & 0400000) {
      struct __ftl_haiku_stat st;
      if (!__haiku_fstatat((int)d, p, &st, 1) && (st.mode & 0170000) == 0120000) return -40;
    }
    int fd = __haiku__kern_open_dir((int)d, p);
    if (fd < 0) return -__ftl_haiku_errno(fd);
    if (flags & 02000000) __haiku_fcntl(fd, 4, 1);
    return fd;
  }
  return __ftl_haiku_ret(__haiku_openat((int)d, p, (int)__ftl_haiku_bits(__ftl_haiku_oflags, (unsigned)flags, 0), (unsigned)mode));
}
long __FTL_NR_memfd_create(long, long flags, long, long, long, long) {
  return __FTL_NR_openat(-100, (long)"/tmp", 020200002 | (flags & 1 ? 02000000 : 0), 0600, 0, 0);
}
long __FTL_NR_close_range(long fd, long last, long, long, long, long) {
  unsigned long l[2];
  if (__haiku_getrlimit(4, l) || l[0] > 65536) l[0] = 65536;
  for (long i = fd; i <= last && i < (long)l[0]; i++) __haiku_close((int)i);
  return 0;
}
static unsigned long __ftl_haiku_len(long n) { return (unsigned long)n > 0x7ffff000UL ? 0x7ffff000UL : (unsigned long)n; }
long __FTL_NR_read(long fd, long p, long n, long, long, long) { return __ftl_haiku_ret(__haiku_read((int)fd, (void*)p, __ftl_haiku_len(n))); }
long __FTL_NR_write(long fd, long p, long n, long, long, long) { return __ftl_haiku_ret(__haiku_write((int)fd, (void*)p, __ftl_haiku_len(n))); }
long __FTL_NR_pread64(long fd, long p, long n, long off, long, long) { return __ftl_haiku_ret(__haiku_pread((int)fd, (void*)p, __ftl_haiku_len(n), off)); }
long __FTL_NR_pwrite64(long fd, long p, long n, long off, long, long) { return __ftl_haiku_ret(__haiku_pwrite((int)fd, (void*)p, __ftl_haiku_len(n), off)); }
long __FTL_NR_lseek(long fd, long off, long whence, long, long, long) {
  return __ftl_haiku_ret(__haiku_lseek((int)fd, off, (int)whence));
}
long __FTL_NR_fdatasync(long fd, long, long, long, long, long) { return __ftl_haiku_ret(__haiku_fdatasync((int)fd)); }
long __FTL_NR_sync(long, long, long, long, long, long) { return __haiku_sync(), 0; }
long __FTL_NR_fadvise64(long, long, long, long, long, long) { return 0; }
long __FTL_NR_readahead(long, long, long, long, long, long) { return 0; }
long __FTL_NR_fallocate(long fd, long mode, long off, long len, long, long) {
  long end = off + len, size = __haiku_lseek((int)fd, 0, 1);
  if (mode) return -95;
  if (off < 0 || len <= 0) return -22;
  if (size < 0) return __ftl_haiku_ret(-1);
  if (!(__haiku_fcntl((int)fd, 8, 0) & 3)) return -9;
  long at = size;
  size = __haiku_lseek((int)fd, 0, 2);
  __haiku_lseek((int)fd, at, 0);
  return size < end ? __ftl_haiku_ret(__haiku_ftruncate((int)fd, end)) : 0;
}
static long __ftl_haiku_stat_out(int r, const struct __ftl_haiku_stat* h, struct stat* st) {
  if (r) return __ftl_haiku_ret(-1);
  memset(st, 0, sizeof *st);
  st->st_dev = (unsigned long)(unsigned)h->dev, st->st_ino = (unsigned long)h->ino;
  st->st_mode = h->mode & 0177777u, st->st_nlink = (unsigned long)(unsigned)h->nlink;
  st->st_uid = h->uid, st->st_gid = h->gid;
  st->st_rdev = (unsigned long)(unsigned)h->rdev, st->st_size = h->size;
  st->st_blksize = h->blksize, st->st_blocks = h->blocks;
  memcpy(&st->st_atim, h->atim, 16), memcpy(&st->st_mtim, h->mtim, 16), memcpy(&st->st_ctim, h->ctim, 16);
  return 0;
}
static int __ftl_haiku_at(long flags) {
  return (flags & 0x100 ? 1 : 0) | (flags & 0x400 ? 2 : 0);
}
long __FTL_NR_fstat(long fd, long st, long, long, long, long) {
  struct __ftl_haiku_stat h;
  return __ftl_haiku_stat_out(__haiku_fstat((int)fd, &h), &h, (struct stat*)st);
}
long __FTL_NR_newfstatat(long d, long path, long st, long flags, long, long) {
  struct __ftl_haiku_stat h;
  char buf[__FTL_HAIKU_PATH];
  if ((flags & 0x1000) && !*(const char*)path) return __FTL_NR_fstat(d, st, 0, 0, 0, 0);
  return __ftl_haiku_stat_out(__haiku_fstatat((int)d, __ftl_haiku_path(path, buf), &h, __ftl_haiku_at(flags)), &h, (struct stat*)st);
}
long __FTL_NR_faccessat2(long d, long p, long mode, long flags, long, long) {
  char buf[__FTL_HAIKU_PATH];
  return __ftl_haiku_ret(__haiku_faccessat((int)d, __ftl_haiku_path(p, buf), (int)mode,
                                           __ftl_haiku_at(flags) | (flags & 0x200 ? 8 : 0)));
}
long __FTL_NR_faccessat(long d, long p, long mode, long, long, long) { return __FTL_NR_faccessat2(d, p, mode, 0, 0, 0); }
long __FTL_NR_unlinkat(long d, long path, long flags, long, long, long) {
  char buf[__FTL_HAIKU_PATH];
  return __ftl_haiku_ret(__haiku_unlinkat((int)d, __ftl_haiku_path(path, buf), flags & 0x200 ? 4 : 0));
}
long __FTL_NR_mkdirat(long d, long p, long mode, long, long, long) {
  return __ftl_haiku_ret(__haiku_mkdirat((int)d, (const char*)p, (unsigned)mode));
}
long __FTL_NR_mknodat(long d, long p, long mode, long, long, long) {
  return d == -100 && (mode & 0170000) == 0010000 ? __ftl_haiku_ret(__haiku_mkfifo((const char*)p, (unsigned)(mode & 07777))) : -38;
}
long __FTL_NR_linkat(long d, long p, long e, long q, long flags, long) {
  char a[__FTL_HAIKU_PATH], b[__FTL_HAIKU_PATH];
  return __ftl_haiku_ret(__haiku_linkat((int)d, __ftl_haiku_path(p, a), (int)e, __ftl_haiku_path(q, b), __ftl_haiku_at(flags)));
}
long __FTL_NR_symlinkat(long t, long d, long p, long, long, long) {
  return __ftl_haiku_ret(__haiku_symlinkat((const char*)t, (int)d, (const char*)p));
}
long __FTL_NR_readlinkat(long d, long path, long p, long n, long, long) {
  char buf[__FTL_HAIKU_PATH];
  const char* q = __ftl_haiku_path(path, buf);
  if (q != buf) return __ftl_haiku_ret(__haiku_readlinkat((int)d, q, (char*)p, (unsigned long)n));
  long len = (long)strlen(q);
  memcpy((void*)p, q, (unsigned long)(len = len < n ? len : n));
  return len;
}
long __FTL_NR_renameat2(long d, long p, long e, long q, long flags, long) {
  if (flags) return -22;
  return __ftl_haiku_ret(__haiku_renameat((int)d, (const char*)p, (int)e, (const char*)q));
}
long __FTL_NR_fchmodat(long d, long p, long mode, long, long, long) {
  return __ftl_haiku_ret(__haiku_fchmodat((int)d, (const char*)p, (unsigned)mode, 0));
}
long __FTL_NR_fchownat(long d, long p, long u, long g, long flags, long) {
  return __ftl_haiku_ret(__haiku_fchownat((int)d, (const char*)p, (unsigned)u, (unsigned)g, __ftl_haiku_at(flags)));
}
long __FTL_NR_utimensat(long d, long p, long times, long flags, long, long) {
  struct timespec t[2];
  if (times) {
    memcpy(t, (void*)times, sizeof t);
    for (int i = 0; i < 2; i++)
      if ((unsigned long)t[i].tv_nsec > 999999999) {
        if (t[i].tv_nsec != 0x3fffffff && t[i].tv_nsec != 0x3ffffffe) return -22;
        t[i].tv_nsec = t[i].tv_nsec == 0x3fffffff ? 1000000000L : 1000000001L;
      }
  }
  return __ftl_haiku_ret(p ? __haiku_utimensat((int)d, (const char*)p, times ? t : 0, __ftl_haiku_at(flags))
                           : __haiku_futimens((int)d, times ? t : 0));
}
long __FTL_NR_getdents64(long fd, long p, long n, long, long, long) {
  char raw[4096];
  unsigned long cap = (unsigned long)n < sizeof raw ? (unsigned long)n : sizeof raw;
  if (cap < 64) return -22;
  long count = __haiku__kern_read_dir((int)fd, raw, cap, 0xffffu);
  if (count < 0) return -__ftl_haiku_errno((int)count);
  char* out = (char*)p;
  long at = 0, pos = 0;
  for (long i = 0; i < count; i++) {
    char* e = raw + at;
    unsigned short reclen = *(unsigned short*)(e + 24);
    unsigned long ino = *(unsigned long*)(e + 8);
    const char* name = e + 26;
    unsigned long namelen = strlen(name);
    unsigned short outlen = (unsigned short)((19 + namelen + 1 + 7) & ~7UL);
    if (pos + outlen > n) break;
    unsigned long off = (unsigned long)(pos + outlen);
    memcpy(out + pos, &ino, 8);
    memcpy(out + pos + 8, &off, 8);
    memcpy(out + pos + 16, &outlen, 2);
    out[pos + 18] = 0;
    memcpy(out + pos + 19, name, namelen + 1);
    if (19 + namelen + 1 < outlen) memset(out + pos + 19 + namelen + 1, 0, outlen - (19 + namelen + 1));
    pos += outlen;
    at += reclen;
  }
  return pos;
}
long __FTL_NR_statfs(long path, long out, long fd, long by_fd, long room, long) {
  struct __ftl_haiku_statvfs h;
  if (by_fd ? __haiku_fstatvfs((int)fd, &h) : __haiku_statvfs((const char*)path, &h)) return __ftl_haiku_ret(-1);
  struct statfs* s = (struct statfs*)out;
  memset(s, 0, room ? (unsigned long)room : sizeof *s);
  s->f_bsize = (long)h.bsize, s->f_frsize = (long)h.frsize, s->f_blocks = h.blocks, s->f_bfree = h.bfree;
  s->f_bavail = h.bavail, s->f_files = h.files, s->f_ffree = h.ffree, s->f_namelen = (long)(h.namemax ? h.namemax : 255);
  s->f_fsid.__val[0] = (int)h.fsid, s->f_fsid.__val[1] = (int)(h.fsid >> 32);
  s->f_flags = (long)h.flag;
  return 0;
}
long __FTL_NR_fstatfs(long fd, long out, long, long, long, long) { return __FTL_NR_statfs(0, out, fd, 1, 0, 0); }
static long __ftl_haiku_fd_flags(long fd, long flags) {
  if (fd >= 0 && (flags & 02000000)) __haiku_fcntl((int)fd, 4, 1);
  if (fd >= 0 && (flags & 04000)) __haiku_fcntl((int)fd, 16, __haiku_fcntl((int)fd, 8, 0) | 0x80);
  return fd;
}
long __FTL_NR_dup3(long fd, long to, long flags, long, long, long) {
  return fd == to ? -22 : __ftl_haiku_fd_flags(__ftl_haiku_ret(__haiku_dup2((int)fd, (int)to)), flags);
}
long __FTL_NR_pipe2(long fds, long flags, long, long, long, long) {
  long r = __ftl_haiku_ret(__haiku_pipe((int*)fds));
  if (!r) __ftl_haiku_fd_flags(((int*)fds)[0], flags), __ftl_haiku_fd_flags(((int*)fds)[1], flags);
  return r;
}
long __FTL_NR_fcntl(long fd, long cmd, long arg, long, long, long) {
  struct __ftl_haiku_flock l;
  struct flock* f = (struct flock*)arg;
  int c;
  switch (cmd) {
    case 0: c = 1; break;
    case 1: c = 2; break;
    case 2: c = 4; break;
    case 3: c = 8; break;
    case 4: c = 16; arg = __ftl_haiku_bits(__ftl_haiku_oflags, (unsigned)arg, 0); break;
    case 5: case 6: case 7:
      l.start = f->l_start, l.len = f->l_len, l.pid = f->l_pid, l.whence = f->l_whence;
      l.type = f->l_type == 0 ? 64 : f->l_type == 1 ? 1024 : 512;
      c = cmd == 5 ? 32 : cmd == 6 ? 128 : 256;
      {
        int r = __haiku_fcntl((int)fd, c, (long)&l);
        if (r != -1 && cmd == 5)
          f->l_start = l.start, f->l_len = l.len, f->l_pid = l.pid, f->l_whence = l.whence,
          f->l_type = l.type == 64 ? 0 : l.type == 1024 ? 1 : 2;
        return __ftl_haiku_ret(r);
      }
    case 1030: c = 512; break;
    default: return -22;
  }
  long r = __ftl_haiku_ret(__haiku_fcntl((int)fd, c, arg));
  return cmd == 3 && r >= 0 ? __ftl_haiku_bits(__ftl_haiku_oflags, (unsigned)r, 1) : r;
}
long __FTL_NR_getcwd(long p, long n, long, long, long, long) {
  return __haiku_getcwd((char*)p, (unsigned long)n) ? (long)strlen((char*)p) + 1 : __ftl_haiku_ret(-1);
}
long __FTL_NR_umask(long m, long, long, long, long, long) { return __haiku_umask((unsigned)m); }
long __FTL_NR_setdomainname(long, long, long, long, long, long) { return -38; }
char* realpath(const char* path, char* out) {
  char buf[1024];
  if (!path) return errno = 22, (char*)0;
  if (!__haiku_realpath(path, buf)) return errno = (int)__ftl_haiku_errno(*__haiku__errnop()), (char*)0;
  unsigned long n = strlen(buf) + 1;
  if (!out && !(out = (char*)malloc(n))) return 0;
  return (char*)memcpy(out, buf, n);
}

long __ftl_haiku_tty(long fd) { return __ftl_haiku_ret(__haiku_isatty((int)fd) - 1); }
static long __ftl_haiku_tcget(int fd, unsigned* k) {
  struct __ftl_haiku_termios h;
  if (__haiku_tcgetattr(fd, &h)) return __ftl_haiku_ret(-1);
  unsigned char* cc = (unsigned char*)(k + 4) + 1;
  memset(k, 0, 36);
  k[0] = __ftl_haiku_bits(__ftl_haiku_iflags, h.iflag, 1);
  k[1] = __ftl_haiku_bits(__ftl_haiku_outflags, h.oflag, 1);
  k[2] = __ftl_haiku_bits(__ftl_haiku_cflags, h.cflag, 1);
  k[3] = __ftl_haiku_bits(__ftl_haiku_lflags, h.lflag, 1);
  for (int i = 0; i < 17; i++)
    if (__ftl_haiku_cc[i] >= 0) cc[i] = h.cc[__ftl_haiku_cc[i]];
  return 0;
}
static long __ftl_haiku_tcset(int fd, int how, const unsigned* k) {
  struct __ftl_haiku_termios h;
  if (__haiku_tcgetattr(fd, &h)) return __ftl_haiku_ret(-1);
  const unsigned char* cc = (const unsigned char*)(k + 4) + 1;
  h.iflag = (unsigned short)__ftl_haiku_bits(__ftl_haiku_iflags, k[0], 0);
  h.oflag = (unsigned short)__ftl_haiku_bits(__ftl_haiku_outflags, k[1], 0);
  h.cflag = (unsigned short)__ftl_haiku_bits(__ftl_haiku_cflags, k[2], 0);
  h.lflag = (unsigned short)__ftl_haiku_bits(__ftl_haiku_lflags, k[3], 0);
  for (int i = 0; i < 17; i++)
    if (__ftl_haiku_cc[i] >= 0) h.cc[__ftl_haiku_cc[i]] = cc[i];
  return __ftl_haiku_ret(__haiku_tcsetattr(fd, how == 0 ? 1 : how == 1 ? 2 : 4, &h));
}
long __FTL_NR_ioctl(long fd, long req, long arg, long, long, long) {
  int f = (int)fd;
  unsigned long r;
  switch ((unsigned)req) {
    case 0x5401: return __ftl_haiku_tcget(f, (unsigned*)arg);
    case 0x5402: case 0x5403: case 0x5404: return __ftl_haiku_tcset(f, (int)req - 0x5402, (const unsigned*)arg);
    case 0x5409: return __ftl_haiku_ret(arg ? __haiku_tcdrain(f) : __haiku_tcsendbreak(f, 0));
    case 0x540A: return __ftl_haiku_ret(__haiku_tcflow(f, (int)(1 << arg)));
    case 0x540B: return __ftl_haiku_ret(__haiku_tcflush(f, (int)arg + 1));
    case 0x5429: r = (unsigned long)__ftl_haiku_ret(__haiku_tcgetsid(f));
      return (long)r < 0 ? (long)r : (*(int*)arg = (int)r, 0);
    case 0x540E: r = 0x8011; break;
    case 0x540F: r = 0x800f; break;
    case 0x5410: r = 0x8010; break;
    case 0x5413: r = 0x800c; break;
    case 0x5414: r = 0x800d; break;
    case 0x541B: r = 0xbe000001u; break;
    case 0x5421: r = 0xbe000000u; break;
    case 0x8933:
      r = __hnet_if_nametoindex((const char*)arg);
      return r ? (*(int*)(arg + 16) = (int)r, 0) : -19;
    case 0x8910: return __hnet_if_indextoname(*(unsigned*)(arg + 16), (char*)arg) ? 0 : -19;
    default: return -25;
  }
  return __ftl_haiku_ret(__haiku_ioctl(f, r, arg));
}
int ttyname_r(int fd, char* buf, unsigned long n) {
  int e = __haiku_ttyname_r(fd, buf, n);
  return e ? (int)__ftl_haiku_errno(e) : 0;
}

long __FTL_NR_mmap(long a, long n, long prot, long flags, long fd, long off) {
  int f = (int)(flags & 3) | (flags & 0x10 ? 4 : 0) | (flags & 0x20 ? 8 : 0) | (flags & 0x4000 ? 16 : 0);
  long r = __haiku_mmap((void*)a, (unsigned long)n, (int)prot, f, (int)fd, off);
  if (r != -1 && (flags & 0x100000) && r != a) return __haiku_munmap((void*)r, (unsigned long)n), -17;
  return __ftl_haiku_ret(r);
}
long __FTL_NR_msync(long a, long n, long flags, long, long, long) {
  return __ftl_haiku_ret(__haiku_msync((void*)a, (unsigned long)n, (int)(flags & 7)));
}
long __FTL_NR_madvise(long a, long n, long advice, long, long, long) {
  if (a & 4095) return -22;
  if (advice >= 0 && advice <= 3) return -__ftl_haiku_errno(__haiku_posix_madvise((void*)a, (unsigned long)n, (int)advice + 1));
  if (advice != 4) return 0;
  long lo = (a + 4095) & -4096L, hi = (a + n) & -4096L;
  if (hi <= lo) return memset((void*)a, 0, (unsigned long)n), 0;
  memset((void*)a, 0, (unsigned long)(lo - a));
  memset((void*)hi, 0, (unsigned long)(a + n - hi));
  long r = __haiku_mmap((void*)lo, (unsigned long)(hi - lo), 3, 2 | 4 | 8, -1, 0);
  return r == lo ? 0 : (memset((void*)lo, 0, (unsigned long)(hi - lo)), 0);
}
int madvise(void* a, unsigned long n, int advice) {
  return (int)__ftl_sysret(__FTL_NR_madvise((long)a, (long)n, advice, 0, 0, 0));
}
long __FTL_NR_mremap(long a, long old, long n, long flags, long, long) {
  long have = (old + 4095) & -4096L, want = (n + 4095) & -4096L;
  if (want < have) __haiku_munmap((void*)(a + want), (unsigned long)(have - want));
  if (want <= have) return a;
  if (!(flags & 1)) return -12;
  long r = __FTL_NR_mmap(0, want, 3, 0x22, -1, 0);
  if (r < 0) return r;
  memcpy((void*)r, (void*)a, (unsigned long)old);
  __haiku_munmap((void*)a, (unsigned long)have);
  return r;
}

long __FTL_NR_clock_gettime(long id, long ts, long, long, long, long) {
  return id < 0 || id > 7 ? -22 : __ftl_haiku_ret(__haiku_clock_gettime(__ftl_haiku_clocks[id], (void*)ts));
}
long __ftl_clock_gettime(long id, long* ts) { return __FTL_NR_clock_gettime((int)id, (long)ts, 0, 0, 0, 0); }
long __FTL_NR_clock_getres(long id, long ts, long, long, long, long) {
  long t[2];
  return id < 0 || id > 7 ? -22 : __ftl_haiku_ret(__haiku_clock_getres(__ftl_haiku_clocks[id], ts ? (void*)ts : t));
}
long __FTL_NR_clock_nanosleep(long id, long flags, long t, long rem, long, long) {
  const long* at = (const long*)t;
  long now[2], d[2];
  if ((unsigned long)at[1] > 999999999 || at[0] < 0) return -22;
  if (!(flags & 1)) return __FTL_NR_nanosleep(t, rem, 0, 0, 0, 0);
  for (;;) {
    long r = __FTL_NR_clock_gettime(id == -6 ? 2 : id, (long)now, 0, 0, 0, 0);
    if (r < 0) return r;
    d[0] = at[0] - now[0], d[1] = at[1] - now[1];
    if (d[1] < 0) d[0]--, d[1] += 1000000000;
    if (d[0] < 0 || (!d[0] && !d[1])) return 0;
    if ((r = __FTL_NR_nanosleep((long)d, 0, 0, 0, 0, 0)) < 0) return r;
  }
}
long __FTL_NR_gettimeofday(long tv, long tz, long, long, long, long) {
  long ts[2];
  long r = __FTL_NR_clock_gettime(0, (long)ts, 0, 0, 0, 0);
  if (tv) ((long*)tv)[0] = ts[0], ((long*)tv)[1] = ts[1] / 1000;
  if (tz) ((int*)tz)[0] = ((int*)tz)[1] = 0;
  return r;
}
long __FTL_NR_setitimer(long which, long v, long old, long, long, long) {
  return __ftl_haiku_ret(__haiku_setitimer((int)which, (void*)v, (void*)old));
}
long __FTL_NR_getitimer(long which, long v, long, long, long, long) {
  return __ftl_haiku_ret(__haiku_getitimer((int)which, (void*)v));
}
long __FTL_NR_times(long t, long, long, long, long, long) {
  long b[4];
  return __ftl_haiku_ret(__haiku_times(t ? (void*)t : b));
}

long __FTL_NR_rt_sigprocmask(long how, long set, long old, long, long, long) {
  unsigned long s = set ? __ftl_haiku_mask(*(unsigned long*)set) : 0, o = 0;
  int e = __haiku_pthread_sigmask((int)how + 1, set ? &s : 0, &o);
  if (e) return -__ftl_haiku_errno(e);
  if (old) *(unsigned long*)old = __ftl_haiku_mask_out(o);
  return 0;
}
long __FTL_NR_rt_sigsuspend(long set, long, long, long, long, long) {
  unsigned long s = __ftl_haiku_mask(*(unsigned long*)set);
  return __ftl_haiku_ret(__haiku_sigsuspend(&s));
}
long __FTL_NR_rt_sigpending(long set, long, long, long, long, long) {
  unsigned long s = 0;
  long r = __ftl_haiku_ret(__haiku_sigpending(&s));
  *(unsigned long*)set = __ftl_haiku_mask_out(s);
  return r;
}
long __FTL_NR_rt_sigtimedwait(long set, long info, long ts, long, long, long) {
  unsigned long s = __ftl_haiku_mask(*(unsigned long*)set), pending = 0;
  long tick[2] = {0, 1000000}, end = ts ? __ftl_now_ns() + ((long*)ts)[0] * 1000000000 + ((long*)ts)[1] : 0;
  int sig = 0;
  while (ts && !(__haiku_sigpending(&pending), pending & s)) {
    if (__ftl_now_ns() >= end) return -11;
    __haiku_nanosleep(tick, 0);
  }
  int e = __haiku_sigwait(&s, &sig);
  if (e) return -__ftl_haiku_errno(e);
  sig = __ftl_haiku_sig_out(sig);
  if (info) memset((void*)info, 0, sizeof(siginfo_t)), *(int*)info = sig;
  return sig;
}
long __FTL_NR_rt_sigaction(long sig, long act, long old, long, long, long) {
  struct __ftl_haiku_sigaction a, o;
  if (act) {
    const unsigned long* k = (const unsigned long*)act;
    a.h = k[0], a.mask = __ftl_haiku_mask(k[3]), a.flags = (int)__ftl_haiku_bits(__ftl_haiku_saflags, (unsigned)k[1], 0), a.pad = 0, a.userdata = 0;
  }
  if (sig > 31 && sig < 65) {
    if (old) memset((void*)old, 0, 32);
    return act ? -22 : 0;
  }
  int hs = __ftl_haiku_sig(sig);
  if (hs == 255) return -22;
  if (__haiku_sigaction(hs, act ? &a : 0, &o)) return __ftl_haiku_ret(-1);
  if (old) {
    unsigned long* k = (unsigned long*)old;
    k[0] = o.h, k[1] = __ftl_haiku_bits(__ftl_haiku_saflags, (unsigned)o.flags, 1), k[2] = 0, k[3] = __ftl_haiku_mask_out(o.mask);
  }
  return 0;
}
void __ftl_host_signal(int sig, void* info, void* uc);
void __ftl_host_thread(struct __ftl_thread* t);
__attribute__((noinline)) long __ftl_host_entry(long which) {
  long never = __haiku_getpid();
  if (never == -1) __ftl_host_signal((int)which, (void*)which, (void*)which);
  return never + which;
}
long __ftl_sig_tramp(long which) { return which ? 0 : __ftl_host_entry(0); }
__attribute__((noinline)) void __ftl_host_signal(int sig, void* info, void* uc) {
  const struct __ftl_haiku_siginfo* h = (const struct __ftl_haiku_siginfo*)info;
  siginfo_t s;
  unsigned long u[128];
  memset(&s, 0, sizeof s);
  sig = __ftl_haiku_sig_out(sig);
  s.si_signo = sig;
  if (h) {
    s.si_errno = (int)__ftl_haiku_errno(h->err);
    s.si_code = h->code;
    if (sig == 4 || sig == 5 || sig == 7 || sig == 8 || sig == 11) s.si_addr = h->addr;
    else {
      s.si_pid = h->pid, s.si_uid = h->uid;
      if (sig == 17) s.si_status = h->status;
      else s.si_ptr = h->value;
    }
  }
  memset(u, 0, sizeof u);
  if (uc) u[5] = __ftl_haiku_mask_out(*(unsigned long*)((char*)uc + 8));
  __ftl_sig_dispatch(sig, &s, u);
}
long __FTL_NR_sigaltstack(long ss, long old, long, long, long, long) {
  struct __ftl_haiku_stack s, o;
  const stack_t* a = (const stack_t*)ss;
  stack_t* b = (stack_t*)old;
  if (a) s.sp = a->ss_sp, s.size = a->ss_size, s.flags = a->ss_flags & 3, s.pad = 0;
  if (__haiku_sigaltstack(a ? &s : 0, &o)) return __ftl_haiku_ret(-1);
  if (b) b->ss_sp = o.sp, b->ss_size = o.size, b->ss_flags = o.flags & 3;
  return 0;
}
__attribute__((noinline)) void __ftl_host_sigmask(long* env) { __FTL_NR_rt_sigprocmask(0, 0, (long)&env[__FTL_SIGJMP_SAVE + 1], 0, 0, 0); }
__attribute__((noinline)) int sigsetjmp(long* env, int savemask) {
  int never = __haiku_getpid();
  if (never == -1) __ftl_host_sigmask(env);
  return never & 0;
}
long __FTL_NR_kill(long pid, long sig, long, long, long, long) {
  return __ftl_haiku_ret(__haiku_kill((int)pid, sig ? __ftl_haiku_sig(sig) : 0));
}

static int __ftl_haiku_status(int s) {
  int low = s & 127;
  if (low == 127) return (s & 0xff) | __ftl_haiku_sig_out(s >> 8 & 0xff) << 8;
  return low ? (s & ~127) | __ftl_haiku_sig_out(low) : s;
}
long __FTL_NR_wait4(long pid, long st, long o, long ru, long, long) {
  int s = 0;
  long r = __ftl_haiku_ret(__haiku_waitpid((int)pid, &s, (int)(o & 3) | (o & 8 ? 4 : 0)));
  if (r > 0 && st) *(int*)st = __ftl_haiku_status(s);
  if (r > 0 && ru) memset((void*)ru, 0, sizeof(struct rusage));
  return r;
}
long __FTL_NR_getrusage(long who, long ru, long, long, long, long) {
  return __ftl_haiku_ret(__haiku_getrusage(who == 1 ? 0 : (int)who, (void*)ru));
}
long __FTL_NR_clone(long, long, long, long, long, long) { return __ftl_haiku_ret(__haiku_fork()); }
long __FTL_NR_execve(long p, long argv, long envp, long, long, long) {
  char buf[__FTL_HAIKU_PATH];
  return __ftl_haiku_ret(__haiku_execve(__ftl_haiku_path(p, buf), (char* const*)argv, (char* const*)envp));
}
long __ftl_spawn_clone(long, char*, int*, int*, char*, struct __ftl_spawn_args* a) {
  int fds[2];
  long m = __haiku_mmap(0, sizeof *a, 3, 1 | 8, -1, 0);
  if (m == -1) return __ftl_haiku_ret(-1);
  long r = __FTL_NR_pipe2((long)fds, 02000000, 0, 0, 0, 0);
  if (r < 0) return __haiku_munmap((void*)m, sizeof *a), r;
  memcpy((void*)m, a, sizeof *a);
  r = __ftl_haiku_ret(__haiku_fork());
  if (!r) __ftl_spawn_child((struct __ftl_spawn_args*)m);
  __haiku_close(fds[1]);
  char c;
  while (r > 0 && __haiku_read(fds[0], &c, 1) == -1 && __ftl_haiku_errno(*__haiku__errnop()) == 4) {}
  __haiku_close(fds[0]);
  a->err = ((struct __ftl_spawn_args*)m)->err;
  __haiku_munmap((void*)m, sizeof *a);
  return r;
}
long __FTL_NR_exit_group(long code, long, long, long, long, long) { return __haiku__exit((int)code), 0; }
long __FTL_NR_setresuid(long, long e, long, long, long, long) { return __ftl_haiku_ret(__haiku_seteuid((unsigned)e)); }
long __FTL_NR_setresgid(long, long e, long, long, long, long) { return __ftl_haiku_ret(__haiku_setegid((unsigned)e)); }
long __FTL_NR_setpriority(long w, long who, long p, long, long, long) { return __ftl_haiku_ret(__haiku_setpriority((int)w, (unsigned)who, (int)p)); }
long __FTL_NR_getpriority(long w, long who, long, long, long, long) {
  *__haiku__errnop() = 0;
  int p = __haiku_getpriority((int)w, (unsigned)who);
  return p == -1 && *__haiku__errnop() ? __ftl_haiku_ret(-1) : 20 - p;
}
long __FTL_NR_getrlimit(long r, long l, long, long, long, long) {
  if (r < 0 || r > 9 || __ftl_haiku_limits[r] < 0) return -22;
  return __ftl_haiku_ret(__haiku_getrlimit(__ftl_haiku_limits[r], (void*)l));
}
long __FTL_NR_setrlimit(long r, long l, long, long, long, long) {
  if (r < 0 || r > 9 || __ftl_haiku_limits[r] < 0) return -22;
  return __ftl_haiku_ret(__haiku_setrlimit(__ftl_haiku_limits[r], (void*)l));
}

long __FTL_NR_uname(long u, long, long, long, long, long) {
  char h[160], *o = (char*)u;
  if (__haiku_uname(h)) return __ftl_haiku_ret(-1);
  memset(o, 0, 390);
  for (int f = 0; f < 5; f++)
    for (int i = 0; i < 32 && h[32 * f + i]; i++) o[65 * f + i] = h[32 * f + i];
  return 0;
}
long __FTL_NR_getrandom(long p, long n, long, long, long, long) {
  unsigned char* b = (unsigned char*)p;
  long done = 0;
  while (done < n) {
    unsigned long chunk = (unsigned long)(n - done) > 256 ? 256 : (unsigned long)(n - done);
    if (__haiku_getentropy(b + done, chunk)) return done ? done : __ftl_haiku_ret(-1);
    done += (long)chunk;
  }
  return done;
}
long __FTL_NR_sched_get_priority_max(long p, long, long, long, long, long) {
  return __ftl_haiku_ret(__haiku_sched_get_priority_max((int)p));
}
long __FTL_NR_sched_get_priority_min(long p, long, long, long, long, long) {
  return __ftl_haiku_ret(__haiku_sched_get_priority_min((int)p));
}
long __FTL_NR_sched_getaffinity(long, long n, long set, long, long, long) {
  long cpus = __haiku_sysconf(35);
  if (cpus < 1) cpus = 1;
  memset((void*)set, 0, (unsigned long)n);
  for (long i = 0; i < cpus && i < n * 8; i++) ((unsigned char*)set)[i / 8] |= (unsigned char)(1 << (i % 8));
  return n;
}
long __ftl_phys_pages(int avail) {
  char info[464];
  if (__haiku_get_system_info(info)) return 0;
  unsigned long max_p = *(unsigned long*)(info + 16), used_p = *(unsigned long*)(info + 24);
  return avail ? (long)(max_p > used_p ? max_p - used_p : 0) : (long)max_p;
}
int getloadavg(double loadavg[], int nelem) {
  (void)loadavg; (void)nelem;
  errno = 38;
  return -1;
}
char* __ftl_host_db_find(int groups, const char* name, unsigned id) {
  struct __ftl_haiku_passwd* p;
  struct __ftl_haiku_group* g;
  unsigned long n = 128, at;
  char* line;
  if (!groups) {
    p = (struct __ftl_haiku_passwd*)(name ? __haiku_getpwnam(name) : __haiku_getpwuid(id));
    if (!p) return 0;
    const char* gecos = p->gecos ? p->gecos : "";
    const char* dir = p->dir ? p->dir : "";
    const char* sh = p->shell ? p->shell : "";
    n += strlen(p->name) + strlen(gecos) + strlen(dir) + strlen(sh);
    if ((line = (char*)malloc(n)))
      snprintf(line, n, "%s:x:%u:%u:%s:%s:%s\n", p->name, p->uid, p->gid, gecos, dir, sh);
    return line;
  }
  g = (struct __ftl_haiku_group*)(name ? __haiku_getgrnam(name) : __haiku_getgrgid(id));
  if (!g) return 0;
  n += strlen(g->name);
  for (const char** m = g->mem; m && *m; m++) n += strlen(*m) + 1;
  if (!(line = (char*)malloc(n))) return 0;
  at = (unsigned long)snprintf(line, n, "%s:x:%u:", g->name, g->gid);
  for (const char** m = g->mem; m && *m; m++) at += (unsigned long)snprintf(line + at, n - at, "%s%s", m == g->mem ? "" : ",", *m);
  return line;
}

static int __ftl_haiku_family(int f) { return f == 1 ? 9 : f == 2 ? 1 : f == 10 ? 5 : f == 0 ? 0 : -1; }
static int __ftl_haiku_family_out(int f) { return f == 9 ? 1 : f == 1 ? 2 : f == 5 ? 10 : f; }
int __ftl_hosts(const char* name, int family, unsigned char (*out)[16], int* fams, int max) {
  struct __ftl_haiku_addrinfo hints = {0, __ftl_haiku_family(family), 1, 0, 0, 0, 0, 0, 0}, *list = 0;
  int n = 0;
  if (__hnet_getaddrinfo(name, 0, &hints, &list)) return 0;
  for (struct __ftl_haiku_addrinfo* a = list; a && n < max; a = a->next) {
    if (a->family != 1 && a->family != 5) continue;
    fams[n] = a->family == 1 ? 2 : 10;
    memcpy(out[n++], a->addr + (a->family == 1 ? 4 : 8), a->family == 1 ? 4 : 16);
  }
  __hnet_freeaddrinfo(list);
  return n;
}
static unsigned __ftl_haiku_addr(long a, long n, unsigned char* b) {
  if (!a) return 0;
  n = n < 0 ? 0 : n > 128 ? 128 : n;
  memcpy(b, (void*)a, (unsigned long)n);
  int f = *(unsigned short*)a;
  if (f == 1 && n > 126) {
    const unsigned char* end = (const unsigned char*)memchr(b + 2, 0, (unsigned long)n - 2);
    if ((end ? end - b : n) > 126) return ~0u;
    n = 126;
  }
  b[0] = (unsigned char)n, b[1] = (unsigned char)__ftl_haiku_family(f);
  return (unsigned)n;
}
static void __ftl_haiku_addr_out(const unsigned char* b, unsigned got, long a, long n) {
  if (!a || !n) return;
  unsigned short f = (unsigned short)__ftl_haiku_family_out(b[1]);
  unsigned room = *(unsigned*)n, k = got < room ? got : room;
  memcpy((void*)a, b, k);
  memcpy((void*)a, &f, k < 2 ? k : 2);
  *(unsigned*)n = got;
}
static int __ftl_haiku_opt(long level, long name) {
  return level == 1 ? __ftl_haiku_map(__ftl_haiku_so, (int)name, 0)
       : level == 0 ? __ftl_haiku_map(__ftl_haiku_ip, (int)name, 0)
       : level == 41 ? __ftl_haiku_map(__ftl_haiku_ip6, (int)name, 0)
       : level == 6 ? __ftl_haiku_map(__ftl_haiku_tcp, (int)name, 0) : -1;
}
long __FTL_NR_socket(long d, long t, long p, long, long, long) {
  int flags = ((int)t & 0xf) | (t & 02000000 ? 0x80000 : 0) | (t & 04000 ? 0x40000 : 0);
  return __ftl_haiku_ret(__hnet_socket(__ftl_haiku_family((int)d), flags, (int)p));
}
long __FTL_NR_socketpair(long d, long t, long p, long fds, long, long) {
  int flags = ((int)t & 0xf) | (t & 02000000 ? 0x80000 : 0) | (t & 04000 ? 0x40000 : 0);
  return __ftl_haiku_ret(__hnet_socketpair(__ftl_haiku_family((int)d), flags, (int)p, (int*)fds));
}
long __FTL_NR_bind(long fd, long a, long n, long, long, long) {
  unsigned char b[128];
  unsigned k = __ftl_haiku_addr(a, n, b);
  if (k == ~0u) return -36;
  return __ftl_haiku_ret(__hnet_bind((int)fd, b, k));
}
long __FTL_NR_connect(long fd, long a, long n, long, long, long) {
  unsigned char b[128];
  unsigned k = __ftl_haiku_addr(a, n, b);
  if (k == ~0u) return -36;
  return __ftl_haiku_ret(__hnet_connect((int)fd, b, k));
}
long __FTL_NR_accept4(long fd, long a, long n, long flags, long, long) {
  unsigned char b[128];
  unsigned k = sizeof b;
  int hf = (flags & 02000000 ? 0x80000 : 0) | (flags & 04000 ? 0x40000 : 0);
  long r = __ftl_haiku_ret(__hnet_accept4((int)fd, b, &k, hf));
  if (r < 0) return r;
  __ftl_haiku_addr_out(b, k, a, n);
  return r;
}
long __FTL_NR_accept(long fd, long a, long n, long, long, long) { return __FTL_NR_accept4(fd, a, n, 0, 0, 0); }
long __FTL_NR_getsockname(long fd, long a, long n, long, long, long) {
  unsigned char b[128];
  unsigned k = sizeof b;
  long r = __ftl_haiku_ret(__hnet_getsockname((int)fd, b, &k));
  if (!r) __ftl_haiku_addr_out(b, k, a, n);
  return r;
}
long __FTL_NR_getpeername(long fd, long a, long n, long, long, long) {
  unsigned char b[128];
  unsigned k = sizeof b;
  long r = __ftl_haiku_ret(__hnet_getpeername((int)fd, b, &k));
  if (!r) __ftl_haiku_addr_out(b, k, a, n);
  return r;
}
long __FTL_NR_sendto(long fd, long p, long n, long flags, long a, long an) {
  unsigned char b[128];
  unsigned k = __ftl_haiku_addr(a, an, b);
  if (k == ~0u) return -36;
  return __ftl_haiku_ret(__hnet_sendto((int)fd, (void*)p, (unsigned long)n, (int)__ftl_haiku_bits(__ftl_haiku_msgs, (unsigned)flags, 0), a ? b : 0, k));
}
long __FTL_NR_recvfrom(long fd, long p, long n, long flags, long a, long an) {
  unsigned char b[128];
  unsigned k = sizeof b;
  long r = __ftl_haiku_ret(__hnet_recvfrom((int)fd, (void*)p, (unsigned long)n, (int)__ftl_haiku_bits(__ftl_haiku_msgs, (unsigned)flags, 0), a ? b : 0, a ? &k : 0));
  if (r >= 0) __ftl_haiku_addr_out(b, k, a, an);
  return r;
}
long __FTL_NR_setsockopt(long fd, long level, long name, long v, long n, long) {
  int o = __ftl_haiku_opt(level, name);
  return o < 0 ? -92 : __ftl_haiku_ret(__hnet_setsockopt((int)fd, level == 1 ? -1 : (int)level, o, (void*)v, (unsigned)n));
}
long __FTL_NR_getsockopt(long fd, long level, long name, long v, long n, long) {
  int o = __ftl_haiku_opt(level, name);
  if (o < 0) return -92;
  long r = __ftl_haiku_ret(__hnet_getsockopt((int)fd, level == 1 ? -1 : (int)level, o, (void*)v, (unsigned*)n));
  if (!r && level == 1 && name == 4) *(int*)v = (int)__ftl_haiku_errno(*(int*)v);
  return r;
}
long __FTL_NR_sendmsg(long fd, long msg, long flags, long, long, long) {
  const struct msghdr* m = (const struct msghdr*)msg;
  unsigned char b[128], c[1024];
  unsigned k = __ftl_haiku_addr((long)m->msg_name, m->msg_namelen, b), n = 0;
  if (k == ~0u) return -36;
  const unsigned char* p = (const unsigned char*)m->msg_control;
  for (unsigned long at = 0; p && at + 16 <= m->msg_controllen;) {
    const struct cmsghdr* h = (const struct cmsghdr*)(p + at);
    unsigned data = (unsigned)h->cmsg_len - 16;
    if (h->cmsg_len < 16 || h->cmsg_len > m->msg_controllen - at || n + 12 + data > sizeof c) return -22;
    if (h->cmsg_level != 1 || h->cmsg_type != 1) return -22;
    unsigned w[3] = {12 + data, 0xffffffffu, 1};
    memcpy(c + n, w, 12), memcpy(c + n + 12, h + 1, data);
    n += (12 + data + 3) & ~3u;
    at += (h->cmsg_len + 7) & ~7UL;
  }
  struct __ftl_haiku_msghdr d = {k ? b : 0, k, 0, m->msg_iov, (int)m->msg_iovlen, 0, n ? c : 0, n, 0};
  return __ftl_haiku_ret(__hnet_sendmsg((int)fd, &d, (int)__ftl_haiku_bits(__ftl_haiku_msgs, (unsigned)flags, 0)));
}
long __FTL_NR_recvmsg(long fd, long msg, long flags, long, long, long) {
  struct msghdr* m = (struct msghdr*)msg;
  unsigned char b[128], c[1024];
  unsigned room = m->msg_control ? (m->msg_controllen < sizeof c ? (unsigned)m->msg_controllen : (unsigned)sizeof c) : 0;
  struct __ftl_haiku_msghdr d = {m->msg_name ? b : 0, m->msg_name ? 128u : 0, 0, m->msg_iov, (int)m->msg_iovlen, 0, room ? c : 0, room, 0};
  long r = __ftl_haiku_ret(__hnet_recvmsg((int)fd, &d, (int)__ftl_haiku_bits(__ftl_haiku_msgs, (unsigned)flags, 0)));
  if (r < 0) return r;
  if (m->msg_name) __ftl_haiku_addr_out(b, d.namelen, (long)m->msg_name, (long)&m->msg_namelen);
  m->msg_flags = (int)__ftl_haiku_bits(__ftl_haiku_msgs, (unsigned)d.flags, 1);
  unsigned long out = 0;
  for (unsigned at = 0; at + 12 <= d.controllen;) {
    unsigned w[3];
    memcpy(w, c + at, 12);
    if (w[0] < 12 || w[0] > d.controllen - at) break;
    unsigned long len = 16 + (w[0] - 12), next = out + ((len + 7) & ~7UL);
    if (out + len > m->msg_controllen) { m->msg_flags |= 8; break; }
    struct cmsghdr h = {len, w[1] == 0xffffffffu ? 1 : (int)w[1], (int)w[2]};
    memcpy((char*)m->msg_control + out, &h, 16), memcpy((char*)m->msg_control + out + 16, c + at + 12, w[0] - 12);
    if (flags & 0x40000000 && h.cmsg_level == 1 && h.cmsg_type == 1)
      for (unsigned i = 12; i + 4 <= w[0]; i += 4) __ftl_haiku_fd_flags(*(int*)(c + at + i), 02000000);
    out = next > m->msg_controllen ? m->msg_controllen : next;
    at += (w[0] + 3) & ~3u;
  }
  m->msg_controllen = out;
  return r;
}
long __FTL_NR_ppoll(long fds, long n, long ts, long mask, long, long) {
  const long* t = (const long*)ts;
  long old, ms = t ? (t[0] > 2000000 ? 2000000000 : t[0] * 1000 + (t[1] + 999999) / 1000000) : -1;
  if (mask) __FTL_NR_rt_sigprocmask(2, mask, (long)&old, 0, 0, 0);
  long r = __ftl_haiku_ret(__haiku_poll((void*)fds, (unsigned long)n, (int)ms));
  if (mask) __FTL_NR_rt_sigprocmask(2, (long)&old, 0, 0, 0, 0);
  return r;
}
long __FTL_NR_pselect6(long n, long r, long w, long e, long ts, long) {
  return __ftl_haiku_ret(__haiku_pselect((int)n, (void*)r, (void*)w, (void*)e, (void*)ts, 0));
}

struct __ftl_haiku_pmutex { unsigned flags; int lock, unused, owner, owner_count; };
struct __ftl_haiku_pcond { unsigned flags; int unused; void* mutex; int waiter_count, lock; };
struct __ftl_haiku_fslot { struct __ftl_haiku_pmutex m; struct __ftl_haiku_pcond c; };
#define __FTL_FSLOT_INIT {{0, 0, -42, -1, 0}, {0, -42, 0, 0, 0}}
static struct __ftl_haiku_fslot __ftl_haiku_futexes[64] = {
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
  __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT, __FTL_FSLOT_INIT,
};
long __FTL_NR_futex(long a, long op, long v, long ts, long, long) {
  struct __ftl_haiku_fslot* s = &__ftl_haiku_futexes[(((unsigned long)a >> 2) ^ ((unsigned long)a >> 10)) & 63];
  __haiku_pthread_mutex_lock(&s->m);
  if (op & 1) {
    __haiku_pthread_cond_broadcast(&s->c);
    __haiku_pthread_mutex_unlock(&s->m);
    return 1;
  }
  if (__FTL_LOAD4((int*)a) != (int)v) {
    __haiku_pthread_mutex_unlock(&s->m);
    return -11;
  }
  int e;
  if (ts) {
    const long* rel = (const long*)ts;
    long abs[2];
    __haiku_clock_gettime(-1, abs);
    abs[0] += rel[0], abs[1] += rel[1];
    if (abs[1] >= 1000000000) abs[0]++, abs[1] -= 1000000000;
    e = __haiku_pthread_cond_timedwait(&s->c, &s->m, abs);
  } else {
    e = __haiku_pthread_cond_wait(&s->c, &s->m);
  }
  __haiku_pthread_mutex_unlock(&s->m);
  return e ? -__ftl_haiku_errno(e) : 0;
}

long __FTL_NR_gettid(long, long, long, long, long, long) { return __haiku_find_thread(0); }
long __FTL_NR_tgkill(long, long tid, long sig, long, long, long) {
  int r = __haiku_send_signal((int)tid, sig ? (unsigned)__ftl_haiku_sig(sig) : 0u);
  return r < 0 ? -__ftl_haiku_errno(r) : 0;
}

volatile long __ftl_tls_slot;
int __ftl_argc;
char** __ftl_argv;
void __ftl_host_init(char* tcb, int argc, char** argv) {
  __ftl_argc = argc, __ftl_argv = argv;
  int slot = __haiku_tls_allocate();
  if (slot < 0) __haiku__exit(134);
  __haiku_tls_set(slot, tcb);
  __ftl_tls_slot = (long)slot * 8;
}
__attribute__((noinline)) void __ftl_host_thread(struct __ftl_thread* t) {
  char* tcb = (char*)(((long)t - 64) & -__ftl_tls_info[3]);
  ((unsigned long*)tcb)[5] = ((unsigned long*)__ftl_tls_info[2])[5];
  __haiku_tls_set((int)(__ftl_tls_slot / 8), tcb);
  __FTL_CAS4(&t->tid, -1, __haiku_find_thread(0));
}
__attribute__((noinline)) long __ftl_clone(long stack, char*, int* ptid, int*, char*, struct __ftl_thread* t) {
  void* attr = 0;
  void* th = 0;
  unsigned long size = ((unsigned long)stack + 4095) & ~4095UL;
  if (size < 65536) size = 65536;
  if (size > (64UL << 20)) size = 64UL << 20;
  __haiku_pthread_attr_init(&attr);
  __haiku_pthread_attr_setdetachstate(&attr, 1);
  int e = __haiku_pthread_attr_setstacksize(&attr, size);
  *ptid = -1;
  if (!e) e = __haiku_pthread_create(&th, &attr, __ftl_host_entry(1), t);
  __haiku_pthread_attr_destroy(&attr);
  if (e == -1) __ftl_host_thread(t), __ftl_thread_main(t);
  if (e) return *ptid = 0, -__ftl_haiku_errno(e);
  while (__FTL_LOAD4(ptid) == -1) __haiku_sched_yield();
  return 1;
}
long __FTL_NR_set_tid_address(long, long, long, long, long, long) { return 0; }
long __FTL_NR_exit(long code, long, long, long, long, long) {
  if (code) __haiku__exit((int)code);
  int* tid = &__FTL_HANDLE(__ftl_self_thread)->tid;
  unsigned long all = ~0UL;
  __haiku_pthread_sigmask(3, &all, 0);
  __FTL_XCHG4(tid, 0);
  __FTL_NR_futex((long)tid, 1, 0x7fffffff, 0, 0, 0);
  __haiku_pthread_exit(0);
}
int pthread_getattr_np(pthread_t t, pthread_attr_t* a) {
  void* attr = 0;
  void* addr = 0;
  unsigned long sz = 0;
  (void)t;
  pthread_attr_init(a);
  if (__haiku_pthread_getattr_np(__haiku_pthread_self(), &attr)) return 3;
  __haiku_pthread_attr_getstack(&attr, &addr, &sz);
  __haiku_pthread_attr_destroy(&attr);
  a->__stack = (long)sz;
  a->__r[1] = (long)addr;
  return 0;
}
int pthread_setname_np(pthread_t t, const char* name) {
  (void)t;
  int e = __haiku_pthread_setname_np(__haiku_pthread_self(), name);
  return e ? (int)__ftl_haiku_errno(e) : 0;
}
int pthread_getname_np(pthread_t t, char* buf, unsigned long n) {
  (void)t;
  int e = __haiku_pthread_getname_np(__haiku_pthread_self(), buf, n);
  return e ? (int)__ftl_haiku_errno(e) : 0;
}
