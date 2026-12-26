// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

#define __builtin_syscall(...) __FTL_SYSCALL6(__VA_ARGS__, 0, 0, 0, 0, 0, 0)
#define __FTL_SYSCALL6(n, a, b, c, d, e, f, ...) \
  n((long)(a), (long)(b), (long)(c), (long)(d), (long)(e), (long)(f))
#define __FTL_DEF(n) long __FTL_NR_##n(long, long, long, long, long, long);
__FTL_DEF(accept) __FTL_DEF(accept4) __FTL_DEF(bind) __FTL_DEF(clock_getres) __FTL_DEF(clock_gettime)
__FTL_DEF(clock_nanosleep) __FTL_DEF(clone) __FTL_DEF(close_range) __FTL_DEF(connect) __FTL_DEF(dup3) __FTL_DEF(execve)
__FTL_DEF(exit) __FTL_DEF(exit_group) __FTL_DEF(faccessat) __FTL_DEF(faccessat2) __FTL_DEF(fadvise64)
__FTL_DEF(fallocate) __FTL_DEF(fchmodat) __FTL_DEF(fchownat) __FTL_DEF(fcntl) __FTL_DEF(fdatasync) __FTL_DEF(fstat)
__FTL_DEF(fstatfs) __FTL_DEF(futex) __FTL_DEF(getcwd) __FTL_DEF(getdents64) __FTL_DEF(getitimer) __FTL_DEF(getpeername)
__FTL_DEF(getpriority) __FTL_DEF(getrandom) __FTL_DEF(getrlimit) __FTL_DEF(getrusage) __FTL_DEF(getsockname)
__FTL_DEF(getsockopt) __FTL_DEF(gettid) __FTL_DEF(gettimeofday) __FTL_DEF(ioctl) __FTL_DEF(kill) __FTL_DEF(linkat)
__FTL_DEF(lseek) __FTL_DEF(madvise) __FTL_DEF(memfd_create) __FTL_DEF(mkdirat) __FTL_DEF(mknodat) __FTL_DEF(mmap)
__FTL_DEF(mremap) __FTL_DEF(msync) __FTL_DEF(newfstatat) __FTL_DEF(openat) __FTL_DEF(pipe2) __FTL_DEF(ppoll)
__FTL_DEF(pread64) __FTL_DEF(pselect6) __FTL_DEF(pwrite64) __FTL_DEF(read) __FTL_DEF(readahead) __FTL_DEF(readlinkat)
__FTL_DEF(recvfrom) __FTL_DEF(recvmsg) __FTL_DEF(renameat2) __FTL_DEF(rt_sigaction) __FTL_DEF(rt_sigpending)
__FTL_DEF(rt_sigprocmask) __FTL_DEF(rt_sigsuspend) __FTL_DEF(rt_sigtimedwait) __FTL_DEF(sched_get_priority_max)
__FTL_DEF(sched_get_priority_min) __FTL_DEF(sched_getaffinity) __FTL_DEF(sendmsg) __FTL_DEF(sendto)
__FTL_DEF(set_tid_address) __FTL_DEF(setdomainname) __FTL_DEF(setitimer) __FTL_DEF(setpriority) __FTL_DEF(setresgid)
__FTL_DEF(setresuid) __FTL_DEF(setrlimit) __FTL_DEF(setsockopt) __FTL_DEF(sigaltstack) __FTL_DEF(socket)
__FTL_DEF(socketpair) __FTL_DEF(statfs) __FTL_DEF(symlinkat) __FTL_DEF(sync) __FTL_DEF(tgkill) __FTL_DEF(times)
__FTL_DEF(umask) __FTL_DEF(uname) __FTL_DEF(unlinkat) __FTL_DEF(utimensat) __FTL_DEF(wait4) __FTL_DEF(write)
#define __FTL_STAT_MODE_WORD 6
#define __FTL_HOST_AUXV {{6, 4096}, {17, 100}}
#define __FTL_O_DIRECTORY 0200000
long __ftl_haiku_tty(long fd);
#define __FTL_TTY_CHECK(fd, buf) __ftl_haiku_tty(fd)

long __ftl_haiku_ret(long r);
#define __FTL_SAME0(R, n) \
  R __haiku_##n(void); long __FTL_NR_##n(long, long, long, long, long, long) { return __ftl_haiku_ret(__haiku_##n()); }
#define __FTL_SAME1(R, n, A) \
  R __haiku_##n(A); long __FTL_NR_##n(long a, long, long, long, long, long) { return __ftl_haiku_ret(__haiku_##n((A)a)); }
#define __FTL_SAME2(R, n, A, B) \
  R __haiku_##n(A, B); \
  long __FTL_NR_##n(long a, long b, long, long, long, long) { return __ftl_haiku_ret(__haiku_##n((A)a, (B)b)); }
#define __FTL_SAME3(R, n, A, B, C) \
  R __haiku_##n(A, B, C); \
  long __FTL_NR_##n(long a, long b, long c, long, long, long) { return __ftl_haiku_ret(__haiku_##n((A)a, (B)b, (C)c)); }
__FTL_SAME0(int, getpid) __FTL_SAME0(int, getppid) __FTL_SAME0(unsigned, getuid) __FTL_SAME0(unsigned, geteuid)
__FTL_SAME0(unsigned, getgid) __FTL_SAME0(unsigned, getegid) __FTL_SAME0(int, setsid) __FTL_SAME0(int, sched_yield)
__FTL_SAME1(int, close, int) __FTL_SAME1(int, chdir, const char*) __FTL_SAME1(int, chroot, const char*)
__FTL_SAME1(int, fchdir, int) __FTL_SAME1(int, fsync, int) __FTL_SAME1(int, dup, int)
__FTL_SAME1(int, setuid, unsigned) __FTL_SAME1(int, setgid, unsigned) __FTL_SAME1(int, getpgid, int)
__FTL_SAME1(int, getsid, int) __FTL_SAME2(int, ftruncate, int, long) __FTL_SAME2(int, truncate, const char*, long)
__FTL_SAME2(int, munmap, void*, unsigned long) __FTL_SAME2(int, mlock, const void*, unsigned long)
__FTL_SAME2(int, munlock, const void*, unsigned long) __FTL_SAME2(int, nanosleep, const void*, void*)
__FTL_SAME2(int, flock, int, int) __FTL_SAME2(int, setpgid, int, int)
__FTL_SAME2(int, getgroups, int, unsigned*) __FTL_SAME2(int, setgroups, int, const unsigned*)
__FTL_SAME2(int, setreuid, unsigned, unsigned) __FTL_SAME2(int, setregid, unsigned, unsigned)
__FTL_SAME2(int, fchmod, int, unsigned) __FTL_SAME2(int, sethostname, const char*, unsigned long)
__FTL_SAME3(int, mprotect, void*, unsigned long, int) __FTL_SAME3(long, readv, int, const void*, int)
__FTL_SAME3(long, writev, int, const void*, int) __FTL_SAME3(int, fchown, int, unsigned, unsigned)

int __hnet_listen(int, int);
long __FTL_NR_listen(long a, long b, long, long, long, long) { return __ftl_haiku_ret(__hnet_listen((int)a, (int)b)); }
int __hnet_shutdown(int, int);
long __FTL_NR_shutdown(long a, long b, long, long, long, long) { return __ftl_haiku_ret(__hnet_shutdown((int)a, (int)b)); }

int* __haiku__errnop(void);
int __haiku_tls_allocate(void);
void __haiku_tls_set(int, void*);
void* __haiku_tls_get(int);
int __haiku_find_thread(const char*);
int __haiku_send_signal(int, unsigned);
int __haiku__get_next_image_info(int, int*, void*, unsigned long);
int __haiku_get_system_info(void*);
int __haiku__kern_open_dir(int, const char*);
long __haiku__kern_read_dir(int, void*, unsigned long, unsigned);
void __haiku__exit(int);
int __haiku_clock_getres(int, void*);
int __haiku_clock_gettime(int, void*);
int __haiku_dup2(int, int);
int __haiku_execve(const char*, char* const*, char* const*);
int __haiku_faccessat(int, const char*, int, int);
int __haiku_fchmodat(int, const char*, unsigned, int);
int __haiku_fchownat(int, const char*, unsigned, unsigned, int);
int __haiku_fcntl(int, int, long);
int __haiku_fork(void);
int __haiku_fdatasync(int);
int __haiku_fstat(int, void*);
int __haiku_fstatat(int, const char*, void*, int);
int __haiku_fstatvfs(int, void*);
int __haiku_futimens(int, const void*);
char* __haiku_getcwd(char*, unsigned long);
int __haiku_getentropy(void*, unsigned long);
void* __haiku_getgrgid(unsigned);
void* __haiku_getgrnam(const char*);
int __haiku_getitimer(int, void*);
int __haiku_getpriority(int, unsigned);
void* __haiku_getpwnam(const char*);
void* __haiku_getpwuid(unsigned);
int __haiku_getrlimit(int, void*);
int __haiku_getrusage(int, void*);
int __haiku_ioctl(int, unsigned long, long);
int __haiku_isatty(int);
int __haiku_kill(int, int);
int __haiku_linkat(int, const char*, int, const char*, int);
long __haiku_lseek(int, long, int);
int __haiku_madvise(void*, unsigned long, int);
int __haiku_mkdirat(int, const char*, unsigned);
int __haiku_mkfifo(const char*, unsigned);
long __haiku_mmap(void*, unsigned long, int, int, int, long);
int __haiku_msync(void*, unsigned long, int);
int __haiku_openat(int, const char*, int, unsigned);
int __haiku_pipe(int*);
int __haiku_poll(void*, unsigned long, int);
int __haiku_posix_madvise(void*, unsigned long, int);
long __haiku_pread(int, void*, unsigned long, long);
int __haiku_pselect(int, void*, void*, void*, const void*, const void*);
int __haiku_pthread_attr_destroy(void*);
int __haiku_pthread_attr_getstack(const void*, void**, unsigned long*);
int __haiku_pthread_attr_init(void*);
int __haiku_pthread_attr_setdetachstate(void*, int);
int __haiku_pthread_attr_setstacksize(void*, unsigned long);
int __haiku_pthread_cond_broadcast(void*);
int __haiku_pthread_cond_timedwait(void*, void*, const void*);
int __haiku_pthread_cond_wait(void*, void*);
int __haiku_pthread_create(void*, const void*, long, void*);
_Noreturn void __haiku_pthread_exit(void*);
int __haiku_pthread_getattr_np(void*, void*);
int __haiku_pthread_getname_np(void*, char*, unsigned long);
int __haiku_pthread_kill(void*, int);
int __haiku_pthread_mutex_lock(void*);
int __haiku_pthread_mutex_unlock(void*);
void* __haiku_pthread_self(void);
int __haiku_pthread_setname_np(void*, const char*);
int __haiku_pthread_sigmask(int, const unsigned long*, unsigned long*);
long __haiku_pwrite(int, const void*, unsigned long, long);
long __haiku_read(int, void*, unsigned long);
long __haiku_readlinkat(int, const char*, char*, unsigned long);
char* __haiku_realpath(const char*, char*);
int __haiku_renameat(int, const char*, int, const char*);
int __haiku_sched_get_priority_max(int);
int __haiku_sched_get_priority_min(int);
int __haiku_setegid(unsigned);
int __haiku_seteuid(unsigned);
int __haiku_setitimer(int, const void*, void*);
int __haiku_setpriority(int, unsigned, int);
int __haiku_setrlimit(int, const void*);
int __haiku_sigaction(int, const void*, void*);
int __haiku_sigaltstack(const void*, void*);
int __haiku_sigpending(unsigned long*);
int __haiku_sigsuspend(const unsigned long*);
int __haiku_sigwait(const unsigned long*, int*);
int __haiku_statvfs(const char*, void*);
int __haiku_symlinkat(const char*, int, const char*);
void __haiku_sync(void);
long __haiku_sysconf(int);
int __haiku_tcdrain(int);
int __haiku_tcflow(int, int);
int __haiku_tcflush(int, int);
int __haiku_tcgetattr(int, void*);
int __haiku_tcgetsid(int);
int __haiku_tcsendbreak(int, int);
int __haiku_tcsetattr(int, int, const void*);
long __haiku_times(void*);
int __haiku_ttyname_r(int, char*, unsigned long);
unsigned __haiku_umask(unsigned);
int __haiku_uname(void*);
int __haiku_unlinkat(int, const char*, int);
int __haiku_utimensat(int, const char*, const void*, int);
int __haiku_waitpid(int, int*, int);
long __haiku_write(int, const void*, unsigned long);

int __hnet_accept(int, void*, unsigned*);
int __hnet_accept4(int, void*, unsigned*, int);
int __hnet_bind(int, const void*, unsigned);
int __hnet_connect(int, const void*, unsigned);
void __hnet_freeaddrinfo(void*);
int __hnet_getaddrinfo(const char*, const char*, const void*, void*);
int __hnet_getpeername(int, void*, unsigned*);
int __hnet_getsockname(int, void*, unsigned*);
int __hnet_getsockopt(int, int, int, void*, unsigned*);
char* __hnet_if_indextoname(unsigned, char*);
unsigned __hnet_if_nametoindex(const char*);
long __hnet_recvfrom(int, void*, unsigned long, int, void*, unsigned*);
long __hnet_recvmsg(int, void*, int);
long __hnet_sendmsg(int, const void*, int);
long __hnet_sendto(int, const void*, unsigned long, int, const void*, unsigned);
int __hnet_setsockopt(int, int, int, const void*, unsigned);
int __hnet_socket(int, int, int);
int __hnet_socketpair(int, int, int, int*);

struct __ftl_haiku_stat {
  int dev, pad0;
  long ino;
  unsigned mode;
  int nlink;
  unsigned uid, gid;
  long size;
  int rdev, blksize;
  long atim[2], mtim[2], ctim[2], crtim[2];
  unsigned type, pad1;
  long blocks;
};
struct __ftl_haiku_termios {
  unsigned short iflag, ispeed, oflag, ospeed, cflag, ispeed_hi, lflag, ospeed_hi;
  char line;
  unsigned char pad0, pad1, cc[11];
};
struct __ftl_haiku_msghdr {
  void* name; unsigned namelen, pad0;
  void* iov; int iovlen, pad1;
  void* control; unsigned controllen; int flags;
};
struct __ftl_haiku_statvfs {
  unsigned long bsize, frsize, blocks, bfree, bavail, files, ffree, favail, fsid, flag, namemax;
};
struct __ftl_haiku_addrinfo {
  int flags, family, socktype, protocol;
  unsigned addrlen, pad0;
  char* canonname;
  unsigned char* addr;
  struct __ftl_haiku_addrinfo* next;
};
struct __ftl_haiku_flock { short type, whence; int pad0; long start, len; int pid, pad1; };
struct __ftl_haiku_sigaction { unsigned long h, mask; int flags, pad; void* userdata; };
struct __ftl_haiku_siginfo {
  int signo, code, err, pid;
  unsigned uid, pad0;
  void* addr;
  int status, pad1;
  long band;
  void* value;
};
struct __ftl_haiku_stack { void* sp; unsigned long size; int flags, pad; };
struct __ftl_haiku_passwd { const char *name, *passwd; unsigned uid, gid; const char *dir, *shell, *gecos; };
struct __ftl_haiku_group { const char *name, *passwd; unsigned gid, pad; const char** mem; };
struct __ftl_haiku_bit { unsigned linux_, haiku; };

static const unsigned char __ftl_haiku_err_gen[16] = {
  12, 5, 13, 22, 22, 22, 22, 22, 22, 110, 4, 11, 22, 22, 16, 1
};
static const unsigned char __ftl_haiku_err_stor[14] = {
  9, 22, 17, 2, 36, 20, 39, 28, 30, 21, 24, 18, 40, 32
};
static const unsigned char __ftl_haiku_err_posix[63] = {
  5, 7, 10, 35, 27, 31, 23, 19, 37, 38, 25, 6, 29, 3, 5, 5,
  33, 34, 91, 93, 96, 97, 98, 99, 100, 101, 102, 103, 104, 106, 107, 108,
  111, 113, 92, 105, 115, 114, 84, 42, 116, 75, 90, 95, 88, 112, 74, 125,
  89, 122, 43, 72, 61, 67, 63, 60, 95, 71, 62, 26, 95, 131, 130
};
static const unsigned char __ftl_haiku_sigs[32] = {
  0, 1, 2, 3, 4, 22, 6, 30, 8, 9, 18, 11, 19, 7, 14, 15,
  0, 5, 12, 10, 13, 16, 17, 26, 28, 29, 27, 24, 20, 0, 0, 25
};
static const struct __ftl_haiku_bit __ftl_haiku_oflags[] = {
  {1, 1}, {2, 2}, {0100, 0x200}, {0200, 0x100}, {0400, 0x1000}, {01000, 0x400},
  {02000, 0x800}, {04000, 0x80}, {010000, 0x40000}, {04010000, 0x10000},
  {0200000, 0x200000}, {0400000, 0x80000}, {02000000, 0x40}, {0, 0}
};
static const struct __ftl_haiku_bit __ftl_haiku_saflags[] = {
  {1, 1}, {2, 2}, {4, 0x40}, {0x08000000, 0x20}, {0x10000000, 0x10},
  {0x40000000, 8}, {0x80000000, 4}, {0, 0}
};
static const struct __ftl_haiku_bit __ftl_haiku_msgs[] = {
  {1, 1}, {2, 2}, {4, 4}, {8, 0x20}, {0x20, 0x10}, {0x40, 0x80},
  {0x80, 8}, {0x100, 0x40}, {0x4000, 0x800}, {0, 0}
};
static const struct __ftl_haiku_bit __ftl_haiku_iflags[] = {
  {1, 1}, {2, 2}, {4, 4}, {8, 8}, {0x10, 0x10}, {0x20, 0x20}, {0x40, 0x40},
  {0x80, 0x80}, {0x100, 0x100}, {0x400, 0x400}, {0x800, 0x800}, {0x1000, 0x1000}, {0, 0}
};
static const struct __ftl_haiku_bit __ftl_haiku_outflags[] = {
  {1, 1}, {4, 4}, {8, 8}, {0x10, 0x10}, {0x20, 0x20}, {0, 0}
};
static const struct __ftl_haiku_bit __ftl_haiku_cflags[] = {
  {0x30, 0x20}, {0x40, 0x40}, {0x80, 0x80}, {0x100, 0x100}, {0x200, 0x200},
  {0x400, 0x400}, {0x800, 0x800}, {0, 0}
};
static const struct __ftl_haiku_bit __ftl_haiku_lflags[] = {
  {1, 1}, {2, 2}, {8, 8}, {0x10, 0x10}, {0x20, 0x20}, {0x40, 0x40},
  {0x80, 0x80}, {0x100, 0x100}, {0x8000, 0x200}, {0, 0}
};
static const signed char __ftl_haiku_cc[17] = {0, 1, 2, 3, 4, 5, 4, -1, 8, 9, 10, 5, -1, -1, -1, -1, 6};
static const signed char __ftl_haiku_clocks[8] = {-1, 0, -2, -3, 0, -1, 0, 0};
static const signed char __ftl_haiku_limits[10] = {1, 3, 2, 5, 0, -1, -1, 4, -1, 6};
static const int __ftl_haiku_so[][2] = {
  {1, 4}, {2, 64}, {3, 0x40000008}, {4, 0x40000007}, {5, 8}, {6, 2}, {7, 0x40000001},
  {8, 0x40000004}, {9, 16}, {10, 32}, {13, 512}, {15, 128}, {18, 0x40000005},
  {19, 0x40000002}, {20, 0x40000006}, {21, 0x40000003}, {30, 1}, {-1, -1}
};
static const int __ftl_haiku_ip[][2] = {
  {1, 3}, {2, 4}, {32, 9}, {33, 10}, {34, 11}, {35, 12}, {36, 13}, {-1, -1}
};
static const int __ftl_haiku_ip6[][2] = {
  {16, 27}, {17, 24}, {18, 25}, {19, 26}, {20, 28}, {21, 29}, {26, 30}, {-1, -1}
};
static const int __ftl_haiku_tcp[][2] = {{1, 1}, {2, 2}, {-1, -1}};
