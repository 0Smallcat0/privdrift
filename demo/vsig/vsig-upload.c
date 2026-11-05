/*
 * vsig-upload -- v2 helper that "checks connectivity" before uploading
 * diagnostics by opening a raw ICMP socket, as ping does.  It exists to show
 * how a small helper spawned with a new security type adds a privilege that
 * reviewers of vsigd's own code would not see.
 */
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (s == -1) {
        perror("vsig-upload: raw socket");
        return EXIT_FAILURE;
    }
    printf("vsig-upload: raw socket ok\n");
    close(s);
    return EXIT_SUCCESS;
}
