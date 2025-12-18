#ifndef PLATFORM_H
#define PLATFORM_H

#if defined(__linux__)
#  define OS_LINUX
#elif defined(__APPLE__) && defined(__MACH__)
#  define OS_MACOS
#elif defined(_WIN32) || defined(__WIN32__) || defined(WIN32)
#  define OS_WINDOWS
#elif defined(__unix__)
#  define OS_UNIX
#else
#  error Unsupported operating system
#endif



#ifdef OS_LINUX
#  define EXE_MAGIC_BYTES ((unsigned char[]){0x7F, 'E', 'L', 'F'})
#  define EXE_MAGIC_SIZE  4
#endif

#ifdef OS_MAC

#endif

#ifdef OS_WINDOWS
#  define EXE_MAGIC_BYTES ((unsigned char[]){'M', 'Z'})
#  define EXE_MAGIC_SIZE  2
#endif

#ifdef OS_UNIX

#endif

#endif /* PLATFORM_H */