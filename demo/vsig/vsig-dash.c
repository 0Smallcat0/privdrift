/*
 * vsig-dash -- reads vehicle signals from vsigd's /dev/vsig and prints them,
 * the way an instrument-cluster process would.
 *
 *   vsig-dash [count] [path]
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    int count = argc > 1 ? atoi(argv[1]) : 3;
    const char *path = argc > 2 ? argv[2] : "/dev/vsig";
    for (int i = 0; i < count; i++) {
        int fd = open(path, O_RDONLY);
        if (fd == -1) {
            perror("vsig-dash: open");
            return EXIT_FAILURE;
        }
        char buf[200];
        ssize_t n = read(fd, buf, sizeof buf - 1);
        close(fd);
        if (n < 0) {
            perror("vsig-dash: read");
            return EXIT_FAILURE;
        }
        buf[n] = '\0';
        fputs(buf, stdout);
    }
    return EXIT_SUCCESS;
}
