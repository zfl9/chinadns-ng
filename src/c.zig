// usually you should only have one `@cImport` in your entire application,
// because it saves the compiler from invoking clang multiple times,
// and prevents inline functions from being duplicated.

// import into the current namespace (c.zig)
// mainly used to access C constants, C typedefs
// please give priority to using functions in the `cc` namespace
const c_import = @cImport({
    @cDefine("_GNU_SOURCE", {});

    @cInclude("stdio.h");
    @cInclude("stdlib.h");
    @cInclude("stdint.h");
    @cInclude("stddef.h");
    @cInclude("string.h");
    @cInclude("errno.h");
    @cInclude("unistd.h");
    @cInclude("signal.h");
    @cInclude("time.h");
    @cInclude("fcntl.h");
    @cInclude("sys/types.h");
    @cInclude("sys/epoll.h");
    @cInclude("sys/socket.h");
    @cInclude("sys/mman.h");
    @cInclude("arpa/inet.h");
    @cInclude("netinet/in.h");
    @cInclude("netinet/tcp.h");
    @cInclude("linux/limits.h");

    @cInclude("src/net.h");
    @cInclude("src/dns.h");
    @cInclude("src/dnl.h");
    @cInclude("src/ipset.h");
    @cInclude("src/misc.h");
    @cInclude("src/wolfssl.h");
});

pub const AF_INET = c_import.AF_INET;
pub const AF_INET6 = c_import.AF_INET6;
pub const DNS_CLASS_IN = c_import.DNS_CLASS_IN;
pub const DNS_EDNS_MAXSIZE = c_import.DNS_EDNS_MAXSIZE;
pub const DNS_EDNS_MINSIZE = c_import.DNS_EDNS_MINSIZE;
pub const DNS_MSG_MAXSIZE = c_import.DNS_MSG_MAXSIZE;
pub const DNS_NAME_MAXLEN = c_import.DNS_NAME_MAXLEN;
pub const DNS_NAME_WIRE_MAXLEN = c_import.DNS_NAME_WIRE_MAXLEN;
pub const DNS_QMSG_MAXSIZE = c_import.DNS_QMSG_MAXSIZE;
pub const DNS_TEST_IP_IS_CHINA_IP = c_import.DNS_TEST_IP_IS_CHINA_IP;
pub const DNS_TEST_IP_NON_CHINA_IP = c_import.DNS_TEST_IP_NON_CHINA_IP;
pub const DNS_TEST_IP_NO_IP_FOUND = c_import.DNS_TEST_IP_NO_IP_FOUND;
pub const DNS_TEST_IP_OTHER_CASE = c_import.DNS_TEST_IP_OTHER_CASE;
pub const DNS_TYPE_A = c_import.DNS_TYPE_A;
pub const DNS_TYPE_AAAA = c_import.DNS_TYPE_AAAA;
pub const EAGAIN = c_import.EAGAIN;
pub const ECANCELED = c_import.ECANCELED;
pub const EINPROGRESS = c_import.EINPROGRESS;
pub const EINTR = c_import.EINTR;
pub const ENOENT = c_import.ENOENT;
pub const EPOLLERR = c_import.EPOLLERR;
pub const EPOLLET = c_import.EPOLLET;
pub const EPOLLHUP = c_import.EPOLLHUP;
pub const EPOLLIN = c_import.EPOLLIN;
pub const EPOLLOUT = c_import.EPOLLOUT;
pub const EPOLLPRI = c_import.EPOLLPRI;
pub const EPOLLRDHUP = c_import.EPOLLRDHUP;
pub const EPOLL_CLOEXEC = c_import.EPOLL_CLOEXEC;
pub const EPOLL_CTL_ADD = c_import.EPOLL_CTL_ADD;
pub const EPOLL_CTL_DEL = c_import.EPOLL_CTL_DEL;
pub const EPOLL_CTL_MOD = c_import.EPOLL_CTL_MOD;
pub const EWOULDBLOCK = c_import.EWOULDBLOCK;
pub const INET6_ADDRSTRLEN = c_import.INET6_ADDRSTRLEN;
pub const IPPROTO_IPV6 = c_import.IPPROTO_IPV6;
pub const IPPROTO_TCP = c_import.IPPROTO_TCP;
pub const IPV4_LEN = c_import.IPV4_LEN;
pub const IPV6_LEN = c_import.IPV6_LEN;
pub const IPV6_V6ONLY = c_import.IPV6_V6ONLY;
pub const MAP_FAILED = c_import.MAP_FAILED;
pub const MAP_PRIVATE = c_import.MAP_PRIVATE;
pub const MSGHDR = c_import.MSGHDR;
pub const O_CLOEXEC = c_import.O_CLOEXEC;
pub const O_NONBLOCK = c_import.O_NONBLOCK;
pub const O_RDONLY = c_import.O_RDONLY;
pub const PATH_MAX = c_import.PATH_MAX;
pub const PROT_READ = c_import.PROT_READ;
pub const RECVMSG = c_import.RECVMSG;
pub const SENDMSG = c_import.SENDMSG;
pub const SIGINT = c_import.SIGINT;
pub const SIGPIPE = c_import.SIGPIPE;
pub const SIGTERM = c_import.SIGTERM;
pub const SIGUSR1 = c_import.SIGUSR1;
pub const SIGUSR2 = c_import.SIGUSR2;
pub const SIG_DEFAULT = c_import.SIG_DEFAULT;
pub const SIG_IGNORE = c_import.SIG_IGNORE;
pub const SOCKET_ERROR_E = c_import.SOCKET_ERROR_E;
pub const SOCKET_PEER_CLOSED_E = c_import.SOCKET_PEER_CLOSED_E;
pub const SOCK_CLOEXEC = c_import.SOCK_CLOEXEC;
pub const SOCK_DGRAM = c_import.SOCK_DGRAM;
pub const SOCK_NONBLOCK = c_import.SOCK_NONBLOCK;
pub const SOCK_STREAM = c_import.SOCK_STREAM;
pub const SOL_SOCKET = c_import.SOL_SOCKET;
pub const SO_ERROR = c_import.SO_ERROR;
pub const SO_KEEPALIVE = c_import.SO_KEEPALIVE;
pub const SO_REUSEADDR = c_import.SO_REUSEADDR;
pub const SO_REUSEPORT = c_import.SO_REUSEPORT;
pub const TAG_CHN = c_import.TAG_CHN;
pub const TAG_GFW = c_import.TAG_GFW;
pub const TAG_NONE = c_import.TAG_NONE;
pub const TAG__MAX = c_import.TAG__MAX;
pub const TCP_KEEPCNT = c_import.TCP_KEEPCNT;
pub const TCP_KEEPIDLE = c_import.TCP_KEEPIDLE;
pub const TCP_KEEPINTVL = c_import.TCP_KEEPINTVL;
pub const TCP_NODELAY = c_import.TCP_NODELAY;
pub const WOLFSSL = c_import.WOLFSSL;
pub const WOLFSSL_CTX = c_import.WOLFSSL_CTX;
pub const WOLFSSL_ERROR_SYSCALL = c_import.WOLFSSL_ERROR_SYSCALL;
pub const WOLFSSL_ERROR_WANT_READ = c_import.WOLFSSL_ERROR_WANT_READ;
pub const WOLFSSL_ERROR_WANT_WRITE = c_import.WOLFSSL_ERROR_WANT_WRITE;
pub const WOLFSSL_ERROR_ZERO_RETURN = c_import.WOLFSSL_ERROR_ZERO_RETURN;
pub const WOLFSSL_OP_NO_COMPRESSION = c_import.WOLFSSL_OP_NO_COMPRESSION;
pub const WOLFSSL_OP_NO_RENEGOTIATION = c_import.WOLFSSL_OP_NO_RENEGOTIATION;
pub const WOLFSSL_SNI_HOST_NAME = c_import.WOLFSSL_SNI_HOST_NAME;
pub const WOLFSSL_SUCCESS = c_import.WOLFSSL_SUCCESS;
pub const WOLFSSL_TLSV1_2 = c_import.WOLFSSL_TLSV1_2;
pub const WOLFSSL_VERIFY_NONE = c_import.WOLFSSL_VERIFY_NONE;
pub const WOLFSSL_VERIFY_PEER = c_import.WOLFSSL_VERIFY_PEER;
pub const _IOLBF = c_import._IOLBF;
pub const calc_hashv = c_import.calc_hashv;
pub const dnl_get_tag = c_import.dnl_get_tag;
pub const dnl_init = c_import.dnl_init;
pub const dnl_is_empty = c_import.dnl_is_empty;
pub const dns_add_ip = c_import.dns_add_ip;
pub const dns_ascii_namelen = c_import.dns_ascii_namelen;
pub const dns_ascii_to_wire = c_import.dns_ascii_to_wire;
pub const dns_check_query = c_import.dns_check_query;
pub const dns_check_reply = c_import.dns_check_reply;
pub const dns_empty_reply = c_import.dns_empty_reply;
pub const dns_get_bufsz = c_import.dns_get_bufsz;
pub const dns_get_id = c_import.dns_get_id;
pub const dns_get_qtype = c_import.dns_get_qtype;
pub const dns_get_rcode = c_import.dns_get_rcode;
pub const dns_get_ttl = c_import.dns_get_ttl;
pub const dns_header_len = c_import.dns_header_len;
pub const dns_is_good = c_import.dns_is_good;
pub const dns_is_tc = c_import.dns_is_tc;
pub const dns_make_reply = c_import.dns_make_reply;
pub const dns_qname_domains = c_import.dns_qname_domains;
pub const dns_question_len = c_import.dns_question_len;
pub const dns_set_id = c_import.dns_set_id;
pub const dns_test_ip = c_import.dns_test_ip;
pub const dns_truncate = c_import.dns_truncate;
pub const dns_update_ttl = c_import.dns_update_ttl;
pub const dns_wire_to_ascii = c_import.dns_wire_to_ascii;
pub const epev_get_events = c_import.epev_get_events;
pub const epev_get_ptrdata = c_import.epev_get_ptrdata;
pub const epev_set_events = c_import.epev_set_events;
pub const epev_set_ptrdata = c_import.epev_set_ptrdata;
pub const fstat_size = c_import.fstat_size;
pub const has_aes = c_import.has_aes;
pub const intmax_t = c_import.intmax_t;
pub extern var ipset_blacklist: bool;
pub const ipset_new_addctx = c_import.ipset_new_addctx;
pub const ipset_new_testctx = c_import.ipset_new_testctx;
pub const is_dir = c_import.is_dir;
pub const max_align_t = c_import.max_align_t;
pub const memcmp = c_import.memcmp;
pub const mode_t = c_import.mode_t;
pub const monotime = c_import.monotime;
pub const net_init = c_import.net_init;
pub const off_t = c_import.off_t;
pub const ptrdiff_t = c_import.ptrdiff_t;
pub const sa_family_t = c_import.sa_family_t;
pub const sig_register = c_import.sig_register;
pub const socklen_t = c_import.socklen_t;
pub const strerror = c_import.strerror;
pub const strlen = c_import.strlen;
pub const struct_epoll_event = c_import.struct_epoll_event;
pub const struct_ipset_addctx = c_import.struct_ipset_addctx;
pub const struct_ipset_testctx = c_import.struct_ipset_testctx;
pub const struct_sockaddr = c_import.struct_sockaddr;
pub const struct_sockaddr_in = c_import.struct_sockaddr_in;
pub const struct_sockaddr_in6 = c_import.struct_sockaddr_in6;
pub const struct_timespec = c_import.struct_timespec;
pub const struct_tm = c_import.struct_tm;
pub const tag_from_name = c_import.tag_from_name;
pub const tag_is_valid = c_import.tag_is_valid;
pub const tag_register = c_import.tag_register;
pub const tag_to_name = c_import.tag_to_name;
pub const time_t = c_import.time_t;
pub const uintmax_t = c_import.uintmax_t;
pub const wolfSSL_CTX_SetMinVersion = c_import.wolfSSL_CTX_SetMinVersion;
pub const wolfSSL_CTX_load_system_CA_certs = c_import.wolfSSL_CTX_load_system_CA_certs;
pub const wolfSSL_CTX_load_verify_locations = c_import.wolfSSL_CTX_load_verify_locations;
pub const wolfSSL_CTX_new = c_import.wolfSSL_CTX_new;
pub const wolfSSL_CTX_set_cipher_list = c_import.wolfSSL_CTX_set_cipher_list;
pub const wolfSSL_CTX_set_options = c_import.wolfSSL_CTX_set_options;
pub const wolfSSL_ERR_error_string = c_import.wolfSSL_ERR_error_string;
pub const wolfSSL_Init = c_import.wolfSSL_Init;
pub const wolfSSL_UseSNI = c_import.wolfSSL_UseSNI;
pub const wolfSSL_check_domain_name = c_import.wolfSSL_check_domain_name;
pub const wolfSSL_connect = c_import.wolfSSL_connect;
pub const wolfSSL_free = c_import.wolfSSL_free;
pub const wolfSSL_get_cipher = c_import.wolfSSL_get_cipher;
pub const wolfSSL_get_error = c_import.wolfSSL_get_error;
pub const wolfSSL_get_version = c_import.wolfSSL_get_version;
pub const wolfSSL_new = c_import.wolfSSL_new;
pub const wolfSSL_read = c_import.wolfSSL_read;
pub const wolfSSL_set_fd = c_import.wolfSSL_set_fd;
pub const wolfSSL_set_verify = c_import.wolfSSL_set_verify;
pub const wolfSSL_write = c_import.wolfSSL_write;
pub const wolfTLS_client_method = c_import.wolfTLS_client_method;

/// assuming CHAR_BIT=8
/// character type (signed or unsigned)
/// currently zig assumes it is **unsigned**
/// https://github.com/ziglang/zig/issues/875
pub const char = u8;

/// assuming CHAR_BIT=8
/// signed integer type
pub const schar = i8;

/// assuming CHAR_BIT=8
/// unsigned integer type
pub const uchar = u8;

/// assuming IEEE-754 binary32 format
/// single precision floating-point type
pub const float = f32;

/// assuming IEEE-754 binary64 format
/// double precision floating-point type
pub const double = f64;

/// u16 big-endian (used to label the byte order)
pub const be16 = u16;

/// u32 big-endian (used to label the byte order)
pub const be32 = u32;

/// u64 big-endian (used to label the byte order)
pub const be64 = u64;
