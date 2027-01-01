/* A TLS backend for curl that leaves TLS to phox, see tls.wit.
 *
 * It takes the place of lib/vtls/rustls.c, curl's backend for rustls. That is even true: phox
 * uses rustls. And it means that nothing else in curl has to change.
 *
 * Only the start is different from a plain connection. After that, curl sends and receives on
 * the same socket, and phox encrypts on the other side of it. */
#include "curl_setup.h"

#ifdef USE_RUSTLS

#include <dirent.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include "urldata.h"
#include "cfilters.h"
#include "curl_trc.h"
#include "curlx/dynbuf.h"
#include "vtls/vtls.h"
#include "vtls/vtls_int.h"
#include "vtls/rustls.h"
#include "vtls/cipher_suite.h"
#include "vtls/x509asn1.h"

#include "tls.h" /* made from tls.wit */

#define MAX_CIPHERS 64
#define MAX_AUTHORITIES (16 * 1024 * 1024)

typedef phox_tls_client_bytes_t bytes_t;

struct phox_end {
  struct sockaddr_storage sa;
};

struct phox_backend_data {
  struct phox_end local, remote;
  phox_tls_client_connection_t c;
  BIT(started);
  BIT(closed);
};

static struct phox_backend_data *backend_of(struct Curl_cfilter *cf)
{
  struct ssl_connect_data *connssl = cf->ctx;
  return connssl->backend;
}

static bytes_t bytes(const void *data, size_t len)
{
  bytes_t b = { (uint8_t *)(uintptr_t)data, len };
  return b;
}

static phox_tls_client_option_bytes_t optional(const void *data, size_t len)
{
  phox_tls_client_option_bytes_t o = { data != NULL, bytes(data, len) };
  return o;
}

static CURLcode phox_fail(struct Curl_easy *data, phox_tls_client_failure_t *f)
{
  CURLcode result = CURLE_SSL_CONNECT_ERROR;
  switch(f->problem) {
  case PHOX_TLS_CLIENT_PROBLEM_CERTIFICATE:
    result = CURLE_PEER_FAILED_VERIFICATION;
    break;
  case PHOX_TLS_CLIENT_PROBLEM_AUTHORITIES:
    result = CURLE_SSL_CACERT_BADFILE;
    break;
  case PHOX_TLS_CLIENT_PROBLEM_REVOKED:
    result = CURLE_SSL_CRL_BADFILE;
    break;
  case PHOX_TLS_CLIENT_PROBLEM_IDENTITY:
    result = CURLE_SSL_CERTPROBLEM;
    break;
  case PHOX_TLS_CLIENT_PROBLEM_CURVES:
    result = CURLE_SSL_CIPHER;
    break;
  default:
    break;
  }
  failf(data, "%.*s", (int)f->message.len, (const char *)f->message.ptr);
  phox_tls_client_failure_free(f);
  return result;
}

static bool address(struct phox_end *end, phox_tls_client_address_t *a)
{
  if(end->sa.ss_family == AF_INET) {
    struct sockaddr_in *in = (void *)&end->sa;
    a->ip = bytes(&in->sin_addr, 4);
    a->port = ntohs(in->sin_port);
    return TRUE;
  }
  if(end->sa.ss_family == AF_INET6) {
    struct sockaddr_in6 *in6 = (void *)&end->sa;
    a->ip = bytes(&in6->sin6_addr, 16);
    a->port = ntohs(in6->sin6_port);
    return TRUE;
  }
  return FALSE;
}

/* phox knows a connection by its two ends, as the socket's number means nothing to it. */
static bool identify(struct phox_backend_data *backend, curl_socket_t sock)
{
  socklen_t len = sizeof(backend->local.sa);
  if(getsockname(sock, (void *)&backend->local.sa, &len))
    return FALSE;
  len = sizeof(backend->remote.sa);
  if(getpeername(sock, (void *)&backend->remote.sa, &len))
    return FALSE;
  return address(&backend->local, &backend->c.local) &&
    address(&backend->remote, &backend->c.remote);
}

static bool read_file(struct dynbuf *out, const char *path)
{
  char buf[8192];
  size_t n;
  bool ok = TRUE;
  FILE *f = fopen(path, "r");
  if(!f)
    return FALSE;
  while(ok && (n = fread(buf, 1, sizeof(buf), f)) > 0)
    ok = !curlx_dyn_addn(out, buf, n);
  ok = ok && !ferror(f);
  fclose(f);
  return ok && !curlx_dyn_addn(out, "\n", 1);
}

/* OpenSSL looks up files by a hash in their name. This just takes them all. */
static bool read_directory(struct dynbuf *out, const char *path)
{
  struct dirent *e;
  struct stat st;
  bool found = FALSE;
  DIR *dir = opendir(path);
  if(!dir)
    return FALSE;
  while((e = readdir(dir))) {
    char *file = curl_maprintf("%s/%s", path, e->d_name);
    if(file && !stat(file, &st) && S_ISREG(st.st_mode))
      found |= read_file(out, file);
    curl_free(file);
  }
  closedir(dir);
  return found;
}

static CURLcode get_authorities(struct Curl_easy *data, const struct ssl_filter_config *config,
                                struct dynbuf *out, phox_tls_client_option_bytes_t *ret)
{
  const char *bad = NULL;
  if(config->ca_info_blob) {
    *ret = optional(config->ca_info_blob->data, config->ca_info_blob->len);
    return CURLE_OK;
  }
  if(!config->CAfile && !config->CApath)
    return CURLE_OK;
  if(config->CAfile && !read_file(out, config->CAfile))
    bad = config->CAfile;
  if(config->CApath && !read_directory(out, config->CApath) && !config->CAfile)
    bad = config->CApath;
  if(bad && config->verifypeer) {
    failf(data, "cannot read the certificate authorities in %s. PHP needs to be allowed to, "
          "but without this option there is no need: phox has its own", bad);
    return CURLE_SSL_CACERT_BADFILE;
  }
  if(curlx_dyn_len(out))
    *ret = optional(curlx_dyn_ptr(out), curlx_dyn_len(out));
  return CURLE_OK;
}

static bool is_pem(const char *type)
{
  return !type || curl_strequal(type, "PEM");
}

static CURLcode get_identity(struct Curl_easy *data, const struct ssl_filter_config *config,
                             struct dynbuf *cert, struct dynbuf *key,
                             phox_tls_client_option_identity_t *ret)
{
  const struct curl_blob *cert_blob = config->cert_blob, *key_blob = config->key_blob;
  const char *key_file = config->key;
  if(!config->clientcert && !cert_blob)
    return CURLE_OK;
  if(!is_pem(config->cert_type) || !is_pem(config->key_type)) {
    failf(data, "phox can only use a client certificate and key in the PEM format");
    return CURLE_SSL_CERTPROBLEM;
  }
  /* One file may hold both. */
  if(!key_blob && !key_file) {
    key_blob = cert_blob;
    key_file = config->clientcert;
  }
  if(!cert_blob && !read_file(cert, config->clientcert)) {
    failf(data, "cannot read the client certificate %s", config->clientcert);
    return CURLE_SSL_CERTPROBLEM;
  }
  if(!key_blob && !read_file(key, key_file)) {
    failf(data, "cannot read the private key %s", key_file);
    return CURLE_SSL_CERTPROBLEM;
  }
  ret->is_some = TRUE;
  ret->val.certificate = cert_blob ? bytes(cert_blob->data, cert_blob->len) :
    bytes(curlx_dyn_ptr(cert), curlx_dyn_len(cert));
  ret->val.key = key_blob ? bytes(key_blob->data, key_blob->len) :
    bytes(curlx_dyn_ptr(key), curlx_dyn_len(key));
  if(config->key_passwd)
    ret->val.password = optional(config->key_passwd, strlen(config->key_passwd));
  return CURLE_OK;
}

static size_t get_ciphers(struct Curl_easy *data, const char *list, uint16_t *ids, size_t n)
{
  const char *ptr, *end;
  for(ptr = list; ptr && *ptr && n < MAX_CIPHERS; ptr = end) {
    uint16_t id = Curl_cipher_suite_walk_str(&ptr, &end);
    if(id)
      ids[n++] = id;
    else if(*ptr)
      infof(data, "ignoring \"%.*s\" in the list of ciphers", (int)(end - ptr), ptr);
  }
  return n;
}

static CURLcode phox_start(struct Curl_cfilter *cf, struct Curl_easy *data)
{
  struct ssl_connect_data *connssl = cf->ctx;
  struct phox_backend_data *backend = connssl->backend;
  const struct ssl_filter_config *config = Curl_ssl_cf_get_filter_config(cf);
  const char *name = connssl->peer.sni ? connssl->peer.sni : connssl->peer.origin->hostname;
  phox_tls_client_options_t options;
  phox_tls_client_failure_t failure;
  struct dynbuf authorities, revoked, cert, key;
  bytes_t alpn[ALPN_ENTRIES_MAX];
  uint16_t ciphers[MAX_CIPHERS];
  CURLcode result;
  size_t i;

  memset(&options, 0, sizeof(options));
  curlx_dyn_init(&authorities, MAX_AUTHORITIES);
  curlx_dyn_init(&revoked, MAX_AUTHORITIES);
  curlx_dyn_init(&cert, DYN_CERTFILE_SIZE);
  curlx_dyn_init(&key, DYN_KEYFILE_SIZE);

  if(!identify(backend, cf->chain->sock)) {
    failf(data, "cannot tell where the connection goes");
    return CURLE_SSL_CONNECT_ERROR;
  }

  options.name = bytes(name, strlen(name));
  options.check_certificate = config->verifypeer;
  options.check_name = config->verifyhost;
  options.resume = config->cache_session;
  options.oldest = config->version == CURL_SSLVERSION_TLSv1_3 ?
    PHOX_TLS_CLIENT_VERSION_TLS13 : PHOX_TLS_CLIENT_VERSION_TLS12;
  options.newest = PHOX_TLS_CLIENT_VERSION_TLS13;
  if(config->version_max == CURL_SSLVERSION_MAX_TLSv1_2)
    options.newest = PHOX_TLS_CLIENT_VERSION_TLS12;
  else if(config->version_max == CURL_SSLVERSION_MAX_TLSv1_1 ||
          config->version_max == CURL_SSLVERSION_MAX_TLSv1_0) {
    failf(data, "TLS 1.2 is the oldest version that phox uses");
    return CURLE_SSL_CONNECT_ERROR;
  }
  if(connssl->alpn) {
    for(i = 0; i < connssl->alpn->count; i++)
      alpn[i] = bytes(connssl->alpn->entries[i], strlen(connssl->alpn->entries[i]));
    options.alpn.ptr = alpn;
    options.alpn.len = i;
  }
  options.ciphers.ptr = ciphers;
  options.ciphers.len = get_ciphers(data, config->cipher_list, ciphers, 0);
  options.ciphers.len = get_ciphers(data, config->cipher_list13, ciphers, options.ciphers.len);
  if(config->curves)
    options.curves = optional(config->curves, strlen(config->curves));

  result = get_authorities(data, config, &authorities, &options.authorities);
  if(!result && config->CRLfile) {
    if(read_file(&revoked, config->CRLfile))
      options.revoked = optional(curlx_dyn_ptr(&revoked), curlx_dyn_len(&revoked));
    else {
      failf(data, "cannot read the revoked certificates in %s", config->CRLfile);
      result = CURLE_SSL_CRL_BADFILE;
    }
  }
  if(!result)
    result = get_identity(data, config, &cert, &key, &options.identity);
  if(!result && !phox_tls_client_start(&backend->c, &options, &failure))
    result = phox_fail(data, &failure);

  curlx_dyn_free(&authorities);
  curlx_dyn_free(&revoked);
  curlx_dyn_free(&cert);
  curlx_dyn_free(&key);
  return result;
}

/* What apps want to know or check about the certificates, besides what phox checks. */
static CURLcode use_certificates(struct Curl_easy *data, struct phox_backend_data *backend,
                                 const char *pinned_key)
{
  phox_tls_client_list_bytes_t certs;
  CURLcode result = CURLE_OK;
  int i, n;

  if(!data->set.ssl.certinfo && !pinned_key)
    return CURLE_OK;
  phox_tls_client_certificates(&backend->c, &certs);
  n = (int)certs.len;
  if(data->set.ssl.certinfo) {
    result = Curl_ssl_init_certinfo(data, n);
    for(i = 0; i < n && !result; i++)
      result = Curl_extract_certinfo(data, i, certs.ptr[i].ptr, certs.ptr[i].ptr + certs.ptr[i].len);
  }
  if(!result && pinned_key) {
    struct Curl_X509certificate cert;
    const struct Curl_asn1Element *pubkey = &cert.subjectPublicKeyInfo;
    memset(&cert, 0, sizeof(cert));
    result = CURLE_SSL_PINNEDPUBKEYNOTMATCH;
    if(n && !Curl_parseX509(&cert, certs.ptr[0].ptr, certs.ptr[0].ptr + certs.ptr[0].len) &&
       pubkey->header && pubkey->end > pubkey->header)
      result = Curl_pin_peer_pubkey(data, pinned_key, (const unsigned char *)pubkey->header,
                                    (size_t)(pubkey->end - pubkey->header));
    if(result)
      failf(data, "SSL: public key does not match pinned public key");
  }
  phox_tls_client_list_bytes_free(&certs);
  return result;
}

static CURLcode phox_connect(struct Curl_cfilter *cf, struct Curl_easy *data, bool *done)
{
  struct ssl_connect_data *connssl = cf->ctx;
  struct phox_backend_data *backend = connssl->backend;
  phox_tls_client_option_session_t session;
  phox_tls_client_failure_t failure;
  CURLcode result;

  *done = FALSE;
  if(!backend->started) {
    result = phox_start(cf, data);
    if(result)
      return result;
    backend->started = TRUE;
    connssl->state = ssl_connection_negotiating;
    connssl->connecting_state = ssl_connect_2;
  }
  if(!phox_tls_client_finish(&backend->c, &session, &failure))
    return phox_fail(data, &failure);
  if(!session.is_some) {
    connssl->io_need = CURL_SSL_IO_NEED_RECV;
    return CURLE_OK;
  }

  connssl->io_need = CURL_SSL_IO_NEED_NONE;
  infof(data, "SSL connection using %.*s / %.*s / %.*s, checked by phox",
        (int)session.val.version.len, (const char *)session.val.version.ptr,
        (int)session.val.cipher.len, (const char *)session.val.cipher.ptr,
        (int)session.val.group.len, (const char *)session.val.group.ptr);
  result = Curl_alpn_set_negotiated(cf, data, connssl,
                                    session.val.alpn.is_some ? session.val.alpn.val.ptr : NULL,
                                    session.val.alpn.is_some ? session.val.alpn.val.len : 0);
  phox_tls_client_session_free(&session.val);
  if(!result)
    result = use_certificates(data, backend, Curl_ssl_cf_get_filter_config(cf)->pinned_key);
  if(result)
    return result;
  connssl->state = ssl_connection_complete;
  *done = TRUE;
  return CURLE_OK;
}

static CURLcode phox_recv(struct Curl_cfilter *cf, struct Curl_easy *data,
                          char *buf, size_t len, size_t *pnread)
{
  struct ssl_connect_data *connssl = cf->ctx;
  CURLcode result = Curl_conn_cf_recv(cf->next, data, buf, len, pnread);
  if(!result && !*pnread)
    connssl->peer_closed = TRUE;
  return result;
}

static CURLcode phox_send(struct Curl_cfilter *cf, struct Curl_easy *data,
                          const void *mem, size_t len, size_t *pnwritten)
{
  CURLcode result = Curl_conn_cf_send(cf->next, data, mem, len, FALSE, pnwritten);
  if(result && result != CURLE_AGAIN) {
    tls_string_t why;
    if(phox_tls_client_refusal(&backend_of(cf)->c, &why)) {
      Curl_reset_fail(data); /* this says more than "I/O error" */
      failf(data, "%.*s", (int)why.len, (const char *)why.ptr);
      tls_string_free(&why);
    }
  }
  return result;
}

static CURLcode phox_shutdown(struct Curl_cfilter *cf, struct Curl_easy *data,
                              bool send_shutdown, bool *done)
{
  struct phox_backend_data *backend = backend_of(cf);
  (void)data;
  if(send_shutdown && backend->started && !backend->closed) {
    backend->closed = TRUE;
    phox_tls_client_close(&backend->c);
  }
  cf->shutdown = TRUE;
  *done = TRUE;
  return CURLE_OK;
}

static void phox_close(struct Curl_cfilter *cf, struct Curl_easy *data)
{
  (void)data;
  memset(backend_of(cf), 0, sizeof(struct phox_backend_data));
}

/* phox says that the socket can be read if it has plain text, so nothing stays behind here. */
static bool phox_data_pending(struct Curl_cfilter *cf, const struct Curl_easy *data)
{
  (void)cf;
  (void)data;
  return FALSE;
}

static CURLcode phox_random(struct Curl_easy *data, unsigned char *entropy, size_t length)
{
  (void)data;
  while(length) {
    size_t n = length < 256 ? length : 256;
    if(getentropy(entropy, n))
      return CURLE_FAILED_INIT;
    entropy += n;
    length -= n;
  }
  return CURLE_OK;
}

static size_t phox_version(char *buffer, size_t size)
{
  return curl_msnprintf(buffer, size, "phox (rustls)");
}

static void *phox_get_internals(struct ssl_connect_data *connssl, CURLINFO info)
{
  (void)connssl;
  (void)info;
  return NULL;
}

const struct Curl_ssl Curl_ssl_rustls = {
  { CURLSSLBACKEND_RUSTLS, "rustls" },
  SSLSUPP_CA_PATH | SSLSUPP_CAINFO_BLOB | SSLSUPP_CRLFILE | SSLSUPP_CERTINFO |
  SSLSUPP_PINNEDPUBKEY | SSLSUPP_CIPHER_LIST | SSLSUPP_TLS13_CIPHERSUITES | SSLSUPP_SSL_EC_CURVES,
  sizeof(struct phox_backend_data),
  NULL,                    /* init */
  NULL,                    /* cleanup */
  phox_version,
  phox_shutdown,
  phox_data_pending,
  phox_random,
  NULL,                    /* cert_status_request */
  phox_connect,
  Curl_ssl_adjust_pollset,
  phox_get_internals,
  phox_close,
  NULL,                    /* close_all */
  NULL,                    /* engines_list */
  phox_recv,
  phox_send,
  NULL,                    /* get_channel_binding */
};

#endif /* USE_RUSTLS */
