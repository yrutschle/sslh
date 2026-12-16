/*
# main: processing of config file, command line options and start the main
# loop.
#
# Copyright (C) 2007-2018  Yves Rutschle
# 
# This program is free software; you can redistribute it
# and/or modify it under the terms of the GNU General Public
# License as published by the Free Software Foundation; either
# version 2 of the License, or (at your option) any later
# version.
# 
# This program is distributed in the hope that it will be
# useful, but WITHOUT ANY WARRANTY; without even the implied
# warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
# PURPOSE.  See the GNU General Public License for more
# details.
# 
# The full text for the General Public License is here:
# http://www.gnu.org/licenses/gpl.html

*/

#define _GNU_SOURCE
#ifdef LIBCONFIG
#include <libconfig.h>
#endif
#ifdef ENABLE_REGEX
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#endif

#include <sys/un.h>

#include "common.h"
#include "probe.h"
#include "log.h"
#include "tcp-probe.h"

#if HAVE_LIBBSD
#include <bsd/unistd.h>
#endif

#if HAVE_LIBCAP
#include <sys/capability.h>
#endif

/* Constants for options that have no one-character shorthand */
#define OPT_ONTIMEOUT   257

static void printcaps(void) {
#if HAVE_LIBCAP
    cap_t caps;
    char* desc;
    ssize_t len;

    caps = cap_get_proc();

    desc = cap_to_text(caps, &len);

    print_message(msg_config, "capabilities: %s\n", desc);

    cap_free(caps);
    cap_free(desc);
#endif
}

static void printsettings(void)
{
    char buf[NI_MAXHOST + 256]; /* 256 > " family %d %d" for reasonable ints */
    size_t i;
    struct sslhcfg_protocols_item *p;
    
    for (i = 0; i < cfg.protocols_len; i++ ) {
        p = &cfg.protocols[i];
        if (p->is_unix) {
            snprintf(buf, sizeof(buf), "unix socket: %s", p->host);
        } else {
            if (p->resolve_on_forward) {
                strcpy(buf, "resolve on forward: ");
                size_t len = strlen(buf);
                snprintf(buf+len, sizeof(buf)-len, "%s:%s", p->host, p->port);
            } else {
                sprintaddr(buf, sizeof(buf), p->saddr);
                size_t len = strlen(buf);
                snprintf(buf+len, sizeof(buf)-len, " family %d %d",
                        p->saddr->ai_family,
                        p->saddr->ai_addr->sa_family);
            }
        }
        print_message(msg_config, 
                      "%s addr: %s. max_cnx: %d libwrap service: %s log_level: %d [%s] [%s] [%s] pp:%d\n",
                      p->name, 
                      buf,
                      p->max_connections,
                      p->service,
                      p->log_level,
                      p->keepalive ? "keepalive" : "",
                      p->fork ? "fork" : "",
                      p->transparent ? "transparent" : "",
                      p->proxyprotocol_is_present ? p->proxyprotocol : -1
                     );
    }
    print_message(msg_config, 
                  "timeout: %d\n"
                  "on-timeout: %s\n"
                  "UDP hash size: %d\n", 
                  cfg.timeout,
                  timeout_protocol()->name,
                  cfg.udp_max_connections);
}


static void setup_regex_probe(struct sslhcfg_protocols_item *p)
#ifdef ENABLE_REGEX
{
    size_t num_patterns, i;
    int error;
    pcre2_code** pattern_list;
    PCRE2_SIZE error_offset;
    PCRE2_UCHAR8 err_str[120];

    num_patterns = p->regex_patterns_len;

    pattern_list = calloc(num_patterns + 1, sizeof(*pattern_list));
    CHECK_ALLOC(pattern_list, "calloc");
    p->data = (void*)pattern_list;

    for (i = 0; i < num_patterns; i++) {
        pattern_list[i] = pcre2_compile((PCRE2_SPTR8)p->regex_patterns[i], 
                                        PCRE2_ZERO_TERMINATED, 0,
                                        &error, &error_offset, NULL);
        if (!pattern_list[i]) {
            pcre2_get_error_message(error, err_str, sizeof(err_str));
            print_message(msg_config_error, "compiling pattern /%s/:%d:%s at offset %ld\n",
                    p->regex_patterns[i], error, err_str, error_offset);
            exit(1);
        }
    }
    probe_regex_matches = pcre2_match_data_create(1, NULL);
}
#else
{
    (void)p;
    return;
}
#endif

/* Perform some fixups on configuration after reading it.
 * if verbose is present, override all other verbose options
 */
void config_finish(struct sslhcfg_item* cfg)
{
    if (cfg->verbose) {
        cfg->verbose_config = cfg->verbose;
	cfg->verbose_config_error = cfg->verbose;
	cfg->verbose_connections = cfg->verbose;
	cfg->verbose_connections_try = cfg->verbose;
	cfg->verbose_connections_error = cfg->verbose;
	cfg->verbose_fd = cfg->verbose;
	cfg->verbose_packets = cfg->verbose;
	cfg->verbose_probe_info = cfg->verbose;
	cfg->verbose_probe_error = cfg->verbose;
	cfg->verbose_system_error = cfg->verbose;
	cfg->verbose_int_error = cfg->verbose;
    }
}

/* Checks that the UNIX socket specified exists and is accessible
 * Dies otherwise
 */
static void check_access_unix_socket(struct sslhcfg_protocols_item* p)
{
    (void)p; /* TODO */
    return;
}


/* For each protocol in the configuration, resolve address and set up protocol
 * options if required
 */
static void config_protocols()
{
    size_t i;
    for (i = 0; i < cfg.protocols_len; i++) {
        struct sslhcfg_protocols_item* p = &(cfg.protocols[i]);

        if (p->is_unix) {
            check_access_unix_socket(p);
        } else if (
            !p->resolve_on_forward &&
            resolve_split_name(&(p->saddr), p->host, p->port)
        ) {
            print_message(msg_config_error, "cannot resolve %s:%s\n",
                          p->host, p->port);
            exit(4);
        }

        p->probe = get_probe(p->name);
        if (!p->probe) {
            print_message(msg_config_error, "%s: probe unknown\n", p->name);
            exit(1);
        }

        if (!strcmp(cfg.protocols[i].name, "regex")) {
            setup_regex_probe(&cfg.protocols[i]);
        }

        if (!strcmp(cfg.protocols[i].name, "tls")) {
            cfg.protocols[i].data = (void*)new_tls_data();
            if (cfg.protocols[i].sni_hostnames_len)
                tls_data_set_list(cfg.protocols[i].data, 0,
                                  (const char**) cfg.protocols[i].sni_hostnames,
                                  cfg.protocols[i].sni_hostnames_len);
            if (cfg.protocols[i].alpn_protocols_len)
                tls_data_set_list(cfg.protocols[i].data, 1, 
                                  (const char**) cfg.protocols[i].alpn_protocols,
                                  cfg.protocols[i].alpn_protocols_len);
        }

        p->timeouts.head = NULL;
        p->timeouts.tail = NULL;
    }
}

static void config_sanity_regex(const struct sslhcfg_protocols_item* prot)
{
    if (prot->regex_patterns_len > 0) {
        if (strcmp(prot->name, "regex") != 0) {
            print_message(msg_config_error, "name: \"%s\"; host: \"%s\"; port: \"%s\": "
                          "regex_patterns setting is only applicable to `regex' probe. Ignoring setting.\n",
                          prot->name, prot->host, prot->port);
        }
#ifndef ENABLE_REGEX
        print_message(msg_config_error, "name: \"%s\"; host: \"%s\"; port: \"%s\": "
                      "Uses regex_patterns, but libpcre2 support was not compiled in. Ignoring setting.\n",
                      prot->name, prot->host, prot->port);
#endif
    }
}

/* If user specified proxyprotocol but it is not compiled in, it should not be
 * ignored as the resulting configuration will most likely not work. In that
 * case, die. */
static void config_sanity_proxyprotocol(const struct sslhcfg_protocols_item* prot)
{
#ifndef HAVE_PROXYPROTOCOL
    if (prot->proxyprotocol_is_present) {
        print_message(msg_config_error, "name: \"%s\"; host: \"%s\"; port: \"%s\": "
                      "Uses proxyprotocol, but libproxyprotocol support was not compiled in.\n",
                      prot->name, prot->host, prot->port);
        exit(1);
    }
#endif
}

static void config_sanity_listen_proxyprotocol(const struct sslhcfg_listen_item* endpoint)
{
#ifndef HAVE_PROXYPROTOCOL
    if (endpoint->proxyprotocol) {
        print_message(msg_config_error, "listen on host: \"%s\"; port: \"%s\": "
                      "Uses proxyprotocol, but libproxyprotocol support was not compiled in.\n",
                      endpoint->host, endpoint->port);
        exit(1);
    }
#endif
}


/* If user specifies libwrap setting but it is not compiled in, it should
 * result in a working configuration, but not what they expected, so warn */
static void config_sanity_libwrap(const struct sslhcfg_protocols_item* prot)
{
#ifndef HAVE_LIBWRAP
    if (prot->service_is_present) {
        print_message(msg_config_error, "name: \"%s\"; host: \"%s\"; port: \"%s\": "
                      "WARNING: `service' specified but libwrap not compiled in. Ignoring setting.\n",
                      prot->name, prot->host, prot->port);
    }
#endif
}

/* sun_path has a fixed, compile-time size (typically 108 chars): a configured
 * unix socket path that does not fit can never work, so reject it once at
 * startup rather than at bind()/connect() time */
static void config_sanity_unix_path(const char* host)
{
    size_t path_max = sizeof(((struct sockaddr_un*)0)->sun_path);

    if (host && strlen(host) >= path_max) {
        print_message(msg_config_error,
                      "unix socket path too long (%zd, max %zd): %s\n",
                      strlen(host), path_max - 1, host);
        exit(4);
    }
}

void config_sanity_check(struct sslhcfg_item* cfg)
{
    size_t i;

/* If compiling with systemd socket support no need to require listen address */
#ifndef SYSTEMD
    if (!cfg->listen_len && !cfg->inetd) {
        print_message(msg_config_error, "No listening address specified; use at least one -p option\n");
        exit(1);
    }
#endif

    for (i = 0; i < cfg->listen_len; i++) {
        config_sanity_listen_proxyprotocol(&cfg->listen[i]);
        if (cfg->listen[i].is_unix)
            config_sanity_unix_path(cfg->listen[i].host);
    }

    for (i = 0; i < cfg->protocols_len; ++i) {
        if (strcmp(cfg->protocols[i].name, "tls") != 0) {
            if (cfg->protocols[i].sni_hostnames_len) {
                print_message(msg_config_error, "name: \"%s\"; host: \"%s\"; port: \"%s\": "
                              "Config option sni_hostnames is only applicable for tls\n",
                              cfg->protocols[i].name, cfg->protocols[i].host, cfg->protocols[i].port);
                exit(1);
            }
            if (cfg->protocols[i].alpn_protocols_len) {
                print_message(msg_config_error, "name: \"%s\"; host: \"%s\"; port: \"%s\": "
                              "Config option alpn_protocols is only applicable for tls\n",
                              cfg->protocols[i].name, cfg->protocols[i].host, cfg->protocols[i].port);
                exit(1);
            }
        }

        config_sanity_regex(&cfg->protocols[i]);
        config_sanity_proxyprotocol(&cfg->protocols[i]);
        config_sanity_libwrap(&cfg->protocols[i]);
        if (cfg->protocols[i].is_unix)
            config_sanity_unix_path(cfg->protocols[i].host);

        if (cfg->protocols[i].is_udp) {
            if (cfg->protocols[i].tfo_ok) {
                print_message(msg_config_error, "name: \"%s\"; host: \"%s\"; port: \"%s\": "
                              "Config option tfo_ok is not applicable for udp connections\n",
                              cfg->protocols[i].name, cfg->protocols[i].host, cfg->protocols[i].port);
                exit(1);
            }
        } else {
            if (!strcmp(cfg->protocols[i].name, "wireguard")) {
                print_message(msg_config_error, "Wireguard works only with UDP\n");
                exit(1);
            }
        }
    }
}

/* Connect stdin, stdout, stderr to /dev/null. It is better to keep them around
 * so they do not get re-used by socket descriptors, and accidently used by
 * some library code.
 */
void close_std(void)
{
    int newfd, i;

    if ((newfd = open("/dev/null", O_RDWR)) != -1) {
        for (i = STDIN_FILENO; i <= STDERR_FILENO; i++)
            dup2(newfd, i);
        /* close the helper handle, unless it landed on a standard fd */
        if (newfd > STDERR_FILENO)
            close(newfd);
    } else {
        print_message(msg_system_error, "Error closing standard filehandles for background daemon\n");
    }
}

static void print_version(void)
{
    printf("%s %s\n", server_type, VERSION);
#ifdef ENABLE_SANITIZER
    printf("ENABLE_SANITIZER\n");
#endif
#ifdef ENABLE_REGEX
    printf("ENABLE_REGEX\n");
#endif
#ifdef LIBCONFIG
    printf("LIBCONFIG\n");
#endif
#ifdef SYSTEMD
    printf("SYSTEMD\n");
#endif
#ifdef COV_TEST
    printf("COV_TEST\n");
#endif
#ifdef HAVE_LIBWRAP
    printf("HAVE_LIBWRAP\n");
#endif
#ifdef HAVE_LANDLOCK
    printf("HAVE_LANDLOCK\n");
#endif
#ifdef HAVE_PROXYPROTOCOL
    printf("HAVE_PROXYPROTOCOL\n");
#endif
#ifdef HAVE_LIBCAP
    printf("HAVE_LIBCAP\n");
#endif
#ifdef HAVE_LIBBSD
    printf("HAVE_LIBBSD\n");
#endif
}

int main(int argc, char *argv[], char* envp[])
{
   (void)envp;
   int res, num_addr_listen;
   struct listen_endpoint *listen_sockets;

   /* Ensure the three standard file descriptors are open before any socket
    * is created. Otherwise socket() may return fd 0-2 and close_std() would
    * later overwrite it with /dev/null, silently dropping a listening
    * socket. */
   for (int i = STDIN_FILENO; i <= STDERR_FILENO; i++)
       if (fcntl(i, F_GETFD) == -1)
           open("/dev/null", O_RDWR);

#if HAVE_LIBBSD
   setproctitle_init(argc, argv, envp);
#endif

   memset(&cfg, 0, sizeof(cfg));
   res = sslhcfg_cl_parse(argc, argv, &cfg);
   if (res) exit(6);
   config_finish(&cfg);

   if (cfg.version) {
       print_version();
       exit(0);
   }

   config_protocols();
   config_sanity_check(&cfg);

   if (cfg.inetd)
   {
       main_inetd();  /* Does not return */
   }

   printsettings();

   num_addr_listen = start_listen_sockets(&listen_sockets);

#ifdef SYSTEMD
   if (num_addr_listen < 1) {
     print_message(msg_config_error, "No listening sockets found, restart sockets or specify addresses in config\n");
     exit(1);
    }
#endif

   if (!cfg.foreground) {
       if (fork() > 0) exit(0); /* Detach */
       close_std();

       /* New session -- become group leader */
       if (getuid() == 0) {
           res = setsid();
           CHECK_RES_DIE(res, "setsid: already process leader");
       }
   }

   setup_signals();

   if (cfg.pidfile)
       write_pid_file(cfg.pidfile);

   /* Open syslog connection before we drop privs/chroot */
   setup_syslog(argv[0]);

   /* Open log file for writing */
   setup_logfile();

   if (cfg.user || cfg.chroot)
       drop_privileges(cfg.user, cfg.chroot);
   setup_landlock();

   printcaps();

   print_message(msg_config, "%s %s started\n", server_type, VERSION);

   main_loop(listen_sockets, num_addr_listen);

   close_logfile();

   free(listen_sockets);

   return 0;
}
