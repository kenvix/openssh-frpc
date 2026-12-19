/* $OpenBSD: canohost.c,v 1.78 2026/02/14 00:18:34 jsg Exp $ */
/*
 * Author: Tatu Ylonen <ylo@cs.hut.fi>
 * Copyright (c) 1995 Tatu Ylonen <ylo@cs.hut.fi>, Espoo, Finland
 *                    All rights reserved
 * Functions for returning the canonical host name of the remote site.
 *
 * As far as I am concerned, the code I have written for this software
 * can be used freely for any purpose.  Any derived versions of this
 * software must be clearly marked as such, and if the derived work is
 * incompatible with the protocol description in the RFC file, it must be
 * called by a name other than "ssh" or "Secure Shell".
 */

#include "includes.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <errno.h>
#include <poll.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>

#include "xmalloc.h"
#include "log.h"
#include "canohost.h"
#include "misc.h"

/* Only the dedicated sshd listener and its re-exec children set this. */
static int forwarded_fd = -1;
static struct sockaddr_storage forwarded;
static socklen_t forwarded_len;

int
frpx_peer(int fd, struct sockaddr *sa, socklen_t *len)
{
	if (fd < 0 || fd != forwarded_fd)
		return getpeername(fd, sa, len);
	memcpy(sa, &forwarded, *len < forwarded_len ? *len : forwarded_len);
	*len = forwarded_len;
	return 0;
}

static int
frpx_exchange(const char *path, const char *request, char *reply, size_t size)
{
	struct sockaddr_un sun;
	struct pollfd p;
	ssize_t n;
	size_t len = strlen(request), got = 0;
	int fd, ret = -1;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (*path != '/' || strlcpy(sun.sun_path, path,
	    sizeof(sun.sun_path)) >= sizeof(sun.sun_path))
		return -1;
	if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) == -1)
		return -1;
	if (set_nonblock(fd) == -1 ||
	    connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1 ||
	    write(fd, request, len) != (ssize_t)len)
		goto out;
	p.fd = fd;
	p.events = POLLIN;
	while (got + 1 < size) {
		if (poll(&p, 1, got ? 0 : 50) <= 0 ||
		    (n = read(fd, reply + got, size - got - 1)) <= 0)
			break;
		got += n;
		if (reply[got - 1] == '\n') {
			reply[got - 1] = '\0';
			ret = 0;
			break;
		}
	}
 out:
	close(fd);
	return ret;
}

int
frpx_restore(int fd)
{
	const char *reply = getenv("FRPX_PEER");
	char host[INET6_ADDRSTRLEN], port[6], extra;
	struct addrinfo hints, *ai;

	forwarded_fd = -1;
	if (getenv("FRPX_SOCKET") == NULL)
		return 0;
	if (reply == NULL || sscanf(reply, "OK %45s %5[0-9]%c",
	    host, port, &extra) != 2 || atoi(port) < 1 || atoi(port) > 65535)
		return -1;
	memset(&hints, 0, sizeof(hints));
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	if (getaddrinfo(host, port, &hints, &ai) != 0)
		return -1;
	if (ai->ai_addrlen <= sizeof(forwarded)) {
		memcpy(&forwarded, ai->ai_addr, ai->ai_addrlen);
		forwarded_len = ai->ai_addrlen;
		forwarded_fd = fd;
	}
	freeaddrinfo(ai);
	return forwarded_fd == -1 ? -1 : 0;
}

int
frpx_accept(int fd)
{
	const char *path = getenv("FRPX_SOCKET");
	char request[160], reply[80], *peer, *local;
	int n;

	forwarded_fd = -1;
	if (path == NULL)
		return 0;
	peer = get_peer_ipaddr(fd);
	if (strcmp(peer, "127.0.0.1") != 0 && strcmp(peer, "::1") != 0) {
		free(peer);
		return -1;
	}
	local = get_local_ipaddr(fd);
	n = snprintf(request, sizeof(request), "LOOKUP %s %d %s %d\n",
	    peer, get_peer_port(fd), local, get_local_port(fd));
	free(peer);
	free(local);
	if (n <= 0 || (size_t)n >= sizeof(request) ||
	    frpx_exchange(path, request, reply, sizeof(reply)) == -1 ||
	    setenv("FRPX_PEER", reply, 1) == -1)
		return -1;
	return frpx_restore(fd);
}

void
frpx_ban(const char *addr)
{
	const char *path = getenv("FRPX_SOCKET");
	char request[80], reply[32];

	if (path == NULL)
		return;
	snprintf(request, sizeof(request), "BAN %s\n", addr);
	if (frpx_exchange(path, request, reply, sizeof(reply)) == -1 ||
	    strcmp(reply, "QUEUED") != 0)
		error("frpc did not queue ban for %s", addr);
}

void
ipv64_normalise_mapped(struct sockaddr_storage *addr, socklen_t *len)
{
	struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)addr;
	struct sockaddr_in *a4 = (struct sockaddr_in *)addr;
	struct in_addr inaddr;
	uint16_t port;

	if (addr->ss_family != AF_INET6 ||
	    !IN6_IS_ADDR_V4MAPPED(&a6->sin6_addr))
		return;

	debug3("Normalising mapped IPv4 in IPv6 address");

	memcpy(&inaddr, ((char *)&a6->sin6_addr) + 12, sizeof(inaddr));
	port = a6->sin6_port;

	memset(a4, 0, sizeof(*a4));

	a4->sin_family = AF_INET;
	*len = sizeof(*a4);
	memcpy(&a4->sin_addr, &inaddr, sizeof(inaddr));
	a4->sin_port = port;
}

/*
 * Returns the local/remote IP-address/hostname of socket as a string.
 * The returned string must be freed.
 */
static char *
get_socket_address(int sock, int remote, int flags)
{
	struct sockaddr_storage addr;
	socklen_t addrlen;
	char ntop[NI_MAXHOST];
	int r;

	if (sock < 0)
		return NULL;

	/* Get IP address of client. */
	addrlen = sizeof(addr);
	memset(&addr, 0, sizeof(addr));

	if (remote) {
		if (frpx_peer(sock, (struct sockaddr *)&addr, &addrlen) != 0)
			return NULL;
	} else {
		if (getsockname(sock, (struct sockaddr *)&addr, &addrlen) != 0)
			return NULL;
	}

	/* Work around Linux IPv6 weirdness */
	if (addr.ss_family == AF_INET6) {
		addrlen = sizeof(struct sockaddr_in6);
		ipv64_normalise_mapped(&addr, &addrlen);
	}

	switch (addr.ss_family) {
	case AF_INET:
	case AF_INET6:
		/* Get the address in ascii. */
		if ((r = getnameinfo((struct sockaddr *)&addr, addrlen, ntop,
		    sizeof(ntop), NULL, 0, flags)) != 0) {
			error_f("getnameinfo %d failed: %s",
			    flags, ssh_gai_strerror(r));
			return NULL;
		}
		return xstrdup(ntop);
	case AF_UNIX:
		/* Get the Unix domain socket path. */
		return xstrdup(((struct sockaddr_un *)&addr)->sun_path);
	default:
		/* We can't look up remote Unix domain sockets. */
		return NULL;
	}
}

char *
get_peer_ipaddr(int sock)
{
	char *p;

	if ((p = get_socket_address(sock, 1, NI_NUMERICHOST)) != NULL)
		return p;
	return xstrdup("UNKNOWN");
}

char *
get_local_ipaddr(int sock)
{
	char *p;

	if ((p = get_socket_address(sock, 0, NI_NUMERICHOST)) != NULL)
		return p;
	return xstrdup("UNKNOWN");
}

char *
get_local_name(int fd)
{
	char *host, myname[NI_MAXHOST];

	/* Assume we were passed a socket */
	if ((host = get_socket_address(fd, 0, NI_NAMEREQD)) != NULL)
		return host;

	/* Handle the case where we were passed a pipe */
	if (gethostname(myname, sizeof(myname)) == -1) {
		verbose_f("gethostname: %s", strerror(errno));
		host = xstrdup("UNKNOWN");
	} else {
		host = xstrdup(myname);
	}

	return host;
}

/* Returns the local/remote port for the socket. */

static int
get_sock_port(int sock, int local)
{
	struct sockaddr_storage from;
	socklen_t fromlen;
	char strport[NI_MAXSERV];
	int r;

	if (sock < 0)
		return -1;
	/* Get IP address of client. */
	fromlen = sizeof(from);
	memset(&from, 0, sizeof(from));
	if (local) {
		if (getsockname(sock, (struct sockaddr *)&from, &fromlen) == -1) {
			error("getsockname failed: %.100s", strerror(errno));
			return 0;
		}
	} else {
		if (frpx_peer(sock, (struct sockaddr *)&from, &fromlen) == -1) {
			debug("getpeername failed: %.100s", strerror(errno));
			return -1;
		}
	}

	/* Work around Linux IPv6 weirdness */
	if (from.ss_family == AF_INET6)
		fromlen = sizeof(struct sockaddr_in6);

	/* Non-inet sockets don't have a port number. */
	if (from.ss_family != AF_INET && from.ss_family != AF_INET6)
		return 0;

	/* Return port number. */
	if ((r = getnameinfo((struct sockaddr *)&from, fromlen, NULL, 0,
	    strport, sizeof(strport), NI_NUMERICSERV)) != 0)
		fatal_f("getnameinfo NI_NUMERICSERV failed: %s",
		    ssh_gai_strerror(r));
	return atoi(strport);
}

int
get_peer_port(int sock)
{
	return get_sock_port(sock, 0);
}

int
get_local_port(int sock)
{
	return get_sock_port(sock, 1);
}
