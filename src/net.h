/* The few socket calls that differ between Linux and Windows. Errors are always
 * the usual errno values, such as ECONNREFUSED. No GTK. */
#ifndef NET_H
#define NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET NetSocket;
#define NET_NO_SOCKET INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
typedef int NetSocket;
#define NET_NO_SOCKET (-1)
#endif

/* How often a connection attempt must be repeated before no answer means
 * anything. Linux repeats a lost first packet by itself. Windows would too, but
 * it then also takes two seconds to accept that a port is closed, so that is
 * turned off. */
#ifdef _WIN32
#define NET_CONNECT_TRIES 2
#else
#define NET_CONNECT_TRIES 1
#endif

/* Must come before any other socket call. May be repeated. */
void net_init(void);

/* Milliseconds on a clock that never runs backwards. */
double net_now_ms(void);
void net_sleep_ms(int ms);

/* Starts a connection without waiting for it, on a new socket that closes with a
 * reset, so that a large scan leaves no ports behind in TIME_WAIT. Returns 0 when
 * connected, EINPROGRESS, or another error. *out is NET_NO_SOCKET if there is no
 * socket to close. */
int net_connect(const struct sockaddr *to, socklen_t len, NetSocket *out);

/* How a connection that was in progress ended: 0 or an error. */
int net_connect_error(NetSocket s);

/* On this computer itself, TCP can connect a socket to itself, which makes a
 * closed port look open. Both ends having the same address gives it away. */
bool net_is_self_connection(NetSocket s);

/* Whether an error means that this computer ran out of something, so that trying
 * again later can help. */
bool net_is_shortage(int error);

void net_close(NetSocket s);

/* The most sockets one engine may have open at a time, up to wanted. */
int net_socket_limit(int wanted);

/* An unconnected UDP socket whose calls never wait, or NET_NO_SOCKET. */
NetSocket net_udp(void);
void net_send_to(NetSocket s, const void *data, size_t len, const struct sockaddr_in *to);
/* Waits up to ms for a message. Returns its length, or 0 if there is none. */
size_t net_receive(NetSocket s, void *data, size_t size, struct sockaddr_in *from, int ms);

/* Waits for many connections at once. Each has a slot, a number below size. */
typedef struct NetWaiter NetWaiter;
NetWaiter *net_waiter_new(int size);
void net_waiter_free(NetWaiter *w);
/* Returns 0 or an error. */
int net_waiter_add(NetWaiter *w, NetSocket s, int slot);
/* Call this before closing the socket. */
void net_waiter_remove(NetWaiter *w, NetSocket s, int slot);
/* Fills slots with those that have ended, at most max, and returns how many, or a
 * negative error. */
int net_waiter_wait(NetWaiter *w, int ms, int *slots, int max);

#endif
