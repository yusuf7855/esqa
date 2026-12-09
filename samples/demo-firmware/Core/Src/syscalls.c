/**
 * Minimal newlib system call layer.
 */
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

extern uint8_t _end;          /* start of the C heap (linker) */
extern uint8_t _heap_limit;   /* end of the C heap (linker)   */

static uint8_t *s_heap_top = NULL;

void *_sbrk(ptrdiff_t incr)
{
    uint8_t *prev;

    if (s_heap_top == NULL)
    {
        s_heap_top = &_end;
    }
    if ((s_heap_top + incr) > &_heap_limit)
    {
        errno = ENOMEM;
        return (void *)-1;
    }
    prev = s_heap_top;
    s_heap_top += incr;
    return prev;
}

int _write(int fd, const char *buf, int len)
{
    (void)fd;
    (void)buf;
    return len;
}

int _read(int fd, char *buf, int len)
{
    (void)fd;
    (void)buf;
    (void)len;
    return 0;
}

int _close(int fd)
{
    (void)fd;
    return -1;
}

int _lseek(int fd, int ptr, int dir)
{
    (void)fd;
    (void)ptr;
    (void)dir;
    return 0;
}

int _fstat(int fd, struct stat *st)
{
    (void)fd;
    st->st_mode = S_IFCHR;
    return 0;
}

int _isatty(int fd)
{
    (void)fd;
    return 1;
}

int _getpid(void)
{
    return 1;
}

int _kill(int pid, int sig)
{
    (void)pid;
    (void)sig;
    errno = EINVAL;
    return -1;
}

void _exit(int status)
{
    (void)status;
    for (;;)
    {
    }
}
