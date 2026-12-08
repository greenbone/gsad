/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "gsad_args.h"

#include "gsad_args_internal.h"
#include "gsad_env.h"      /* for environment variables */
#include "gsad_settings.h" /* for defaults */

#include <gvm/util/fileutils.h>

#define COPYRIGHT                                                        \
  "Copyright (C) 2010 - 2026 Greenbone AG\n"                             \
  "License: AGPL-3.0-or-later\n"                                         \
  "This is free software: you are free to change and redistribute it.\n" \
  "There is NO WARRANTY, to the extent permitted by law.\n\n"

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "gsad args"

int
gsad_args_parse (int argc, char **argv, gsad_args_t *args)
{
  // Strings
  gchar *drop, *gnutls_priorities, *http_frame_opts, *http_csp;
  gchar *unix_socket_owner, *unix_socket_group, *unix_socket_mode;
  gchar *http_coep, *http_coop, *http_corp, *http_cors;
  // String arrays
  gchar **gsad_address_string;
  // Filenames
  gchar *manager_unix_socket_path;
  gchar *ssl_private_key_filename, *ssl_certificate_filename;
  gchar *dh_params_filename, *unix_socket_path;
  gchar *gsad_log_config_filename, *gsad_pid_filename;
  gchar *gsad_static_content_directory;

  drop = NULL;
  gnutls_priorities = NULL;
  http_frame_opts = NULL;
  http_csp = NULL;
  unix_socket_owner = NULL;
  unix_socket_group = NULL;
  unix_socket_mode = NULL;
  http_coep = NULL;
  http_coop = NULL;
  http_corp = NULL;
  http_cors = NULL;

  gsad_address_string = NULL;

  manager_unix_socket_path = NULL;
  ssl_private_key_filename = NULL;
  ssl_certificate_filename = NULL;
  dh_params_filename = NULL;
  unix_socket_path = NULL;
  gsad_log_config_filename = NULL;
  gsad_pid_filename = NULL;
  gsad_static_content_directory = NULL;

  GError *error = NULL;
  GOptionContext *option_context;
  GOptionEntry option_entries[] = {
    {"drop-privileges", 0, 0, G_OPTION_ARG_STRING, &drop,
     "Drop privileges to <user>.", "<user>"},
    {"foreground", 'f', 0, G_OPTION_ARG_NONE, &args->foreground,
     "Run in foreground.", NULL},
    {"http-only", 0, 0, G_OPTION_ARG_NONE, &args->http_only,
     "Serve HTTP only, without SSL. Implies --no-redirect.", NULL},
    {"listen", 0, 0, G_OPTION_ARG_STRING_ARRAY, &gsad_address_string,
     "Listen on <address>.", "<address>"},
    {"port", 'p', 0, G_OPTION_ARG_INT, &args->gsad_port,
     "Use port number <number>.", "<number>"},
    {"rport", 'r', 0, G_OPTION_ARG_INT, &args->gsad_redirect_port,
     "Redirect HTTP from this port number <number>.", "<number>"},
    {"no-redirect", 0, 0, G_OPTION_ARG_NONE, &args->no_redirect,
     "Don't redirect HTTP to HTTPS (implied when using --http-only).", NULL},
    {"verbose", 'v', 0, G_OPTION_ARG_NONE, &args->verbose,
     "Has no effect.  See INSTALL for logging config.", NULL},
    {"version", 'V', 0, G_OPTION_ARG_NONE, &args->print_version,
     "Print version and exit.", NULL},
    {"ssl-private-key", 'k', 0, G_OPTION_ARG_FILENAME,
     &ssl_private_key_filename,
     "Use <file> as the private key for HTTPS. Defaults "
     "to " DEFAULT_GSAD_TLS_PRIVATE_KEY,
     "<file>"},
    {"ssl-certificate", 'c', 0, G_OPTION_ARG_FILENAME,
     &ssl_certificate_filename,
     "Use <file> as the certificate for HTTPS. Defaults "
     "to " DEFAULT_GSAD_TLS_CERTIFICATE,
     "<file>"},
    {"dh-params", 0, 0, G_OPTION_ARG_FILENAME, &dh_params_filename,
     "Diffie-Hellman parameters file", "<file>"},
    {"do-chroot", 0, 0, G_OPTION_ARG_NONE, &args->do_chroot,
     "Do chroot into the static content directory.", NULL},
    {"secure-cookie", 0, 0, G_OPTION_ARG_NONE, &args->secure_cookie,
     "Use a secure cookie (implied when using HTTPS).", NULL},
    {"timeout", 0, 0, G_OPTION_ARG_INT, &args->session_timeout,
     "Minutes of user idle time before session expires. Defaults "
     "to " G_STRINGIFY (DEFAULT_SESSION_TIMEOUT) " minutes",
     "<number>"},
    {"client-watch-interval", 0, 0, G_OPTION_ARG_INT,
     &args->client_watch_interval,
     "Check if client connection was closed every <number> seconds."
     " 0 to disable. Defaults to " G_STRINGIFY (
       DEFAULT_CLIENT_WATCH_INTERVAL) ".",
     "<number>"},
    {"debug-tls", 0, 0, G_OPTION_ARG_INT, &args->debug_tls,
     "Enable TLS debugging at <level>", "<level>"},
    {"gnutls-priorities", 0, 0, G_OPTION_ARG_STRING, &gnutls_priorities,
     "GnuTLS priorities string.", "<string>"},
    {"http-frame-opts", 0, 0, G_OPTION_ARG_STRING, &http_frame_opts,
     "X-Frame-Options HTTP header.  Defaults to "
     "\"" DEFAULT_GSAD_X_FRAME_OPTIONS "\".",
     "<frame-opts>"},
    {"http-csp", 0, 0, G_OPTION_ARG_STRING, &http_csp,
     "Content-Security-Policy HTTP header.  Defaults to "
     "\"" DEFAULT_GSAD_CONTENT_SECURITY_POLICY "\".",
     "<csp>"},
    {"http-sts", 0, 0, G_OPTION_ARG_NONE, &args->hsts_enabled,
     "Enable HTTP Strict-Transport-Security header.", NULL},
    {"http-sts-max-age", 0, 0, G_OPTION_ARG_INT, &args->hsts_max_age,
     "max-age in seconds for HTTP Strict-Transport-Security header."
     "  Defaults to \"" G_STRINGIFY (DEFAULT_GSAD_HSTS_MAX_AGE) "\".",
     "<max-age>"},
    {"ignore-x-real-ip", 0, 0, G_OPTION_ARG_NONE, &args->ignore_x_real_ip,
     "Do not use X-Real-IP to determine the client address.", NULL},
    {"per-ip-connection-limit", 0, 0, G_OPTION_ARG_INT,
     &args->per_ip_connection_limit,
     "Sets the maximum number of connections per ip. Use 0 for unlimited. "
     "Default is " G_STRINGIFY (DEFAULT_GSAD_PER_IP_CONNECTION_LIMIT) ".",
     "<number>"},
    {"unix-socket", 0, 0, G_OPTION_ARG_FILENAME, &unix_socket_path,
     "Path to unix socket to listen on. Set to listen on a unix socket.",
     "<file>"},
    {"unix-socket-owner", 0, 0, G_OPTION_ARG_STRING, &unix_socket_owner,
     "Owner of the unix socket", "<string>"},
    {"unix-socket-group", 0, 0, G_OPTION_ARG_STRING, &unix_socket_group,
     "Group of the unix socket", "<string>"},
    {"unix-socket-mode", 0, 0, G_OPTION_ARG_STRING, &unix_socket_mode,
     "File mode of the unix socket", "<string>"},
    {"munix-socket", 0, 0, G_OPTION_ARG_FILENAME, &manager_unix_socket_path,
     "Path to unix socket of gvmd", "<file>"},
    {"http-coep", 0, 0, G_OPTION_ARG_STRING, &http_coep,
     "Set Cross-Origin-Embedder-Policy (COEP) http header ", "<coep>"},
    {"http-coop", 0, 0, G_OPTION_ARG_STRING, &http_coop,
     "Set Cross-Origin-Resource-Policy (COOP) http header ", "<coop>"},
    {"http-corp", 0, 0, G_OPTION_ARG_STRING, &http_corp,
     "Set Cross-Origin-Resource-Policy (CORP) http header ", "<corp>"},
    {"http-cors", 0, 0, G_OPTION_ARG_STRING, &http_cors,
     "Set Cross-Origin Resource Sharing (CORS) allow origin http header ",
     "<cors>"},
    {"user-session-limit", 0, 0, G_OPTION_ARG_INT, &args->user_session_limit,
     "Set maximum number of active password sessions per user. Ignored with "
     "--jwt-requested. 0 for unlimited. "
     "Defaults to 0.",
     "<max-sessions>"},
    {"log-config", 0, 0, G_OPTION_ARG_FILENAME, &gsad_log_config_filename,
     "Path to logging configuration file. Defaults to " GSAD_CONFIG_DIR
     "gsad_log.conf",
     "<file>"},
    {"pid-file", 0, 0, G_OPTION_ARG_FILENAME, &gsad_pid_filename,
     "Path to PID file. Defaults to " DEFAULT_GSAD_PID_FILE, "<file>"},
    {"static-content", 0, 0, G_OPTION_ARG_FILENAME,
     &gsad_static_content_directory,
     "Path to static content directory. Defaults "
     "to " DEFAULT_GSAD_STATIC_CONTENT_DIRECTORY,
     "<directory>"},
    {"api-only", 0, 0, G_OPTION_ARG_NONE, &args->api_only,
     "Run in API-only mode, disabling serving of static content.", NULL},
    {"jwt-requested", 0, 0, G_OPTION_ARG_NONE, &args->jwt_requested,
     "Enable JWT-based mode using the token returned in the login response.",
     NULL},
    {NULL}};

  option_context =
    g_option_context_new ("- Greenbone Security Assistant Daemon");

  g_option_context_set_summary (option_context, COPYRIGHT);

  g_option_context_add_main_entries (option_context, option_entries, NULL);
  if (!g_option_context_parse (option_context, &argc, &argv, &error))
    {
      g_critical ("%s: %s\n\n", __func__, error->message);
      g_option_context_free (option_context);
      return 1;
    }

  g_option_context_free (option_context);

  if (drop)
    {
      g_free (args->drop);
      args->drop = drop;
    }

  if (gnutls_priorities)
    {
      g_free (args->gnutls_priorities);
      args->gnutls_priorities = gnutls_priorities;
    }

  if (http_frame_opts)
    {
      g_free (args->http_frame_opts);
      args->http_frame_opts = http_frame_opts;
    }

  if (http_csp)
    {
      g_free (args->http_csp);
      args->http_csp = http_csp;
    }

  if (unix_socket_owner)
    {
      g_free (args->unix_socket_owner);
      args->unix_socket_owner = unix_socket_owner;
    }

  if (unix_socket_group)
    {
      g_free (args->unix_socket_group);
      args->unix_socket_group = unix_socket_group;
    }

  if (unix_socket_mode)
    {
      g_free (args->unix_socket_mode);
      args->unix_socket_mode = unix_socket_mode;
    }

  if (manager_unix_socket_path)
    {
      g_free (args->manager_unix_socket_path);
      args->manager_unix_socket_path = manager_unix_socket_path;
    }

  if (http_coep)
    {
      g_free (args->http_coep);
      args->http_coep = http_coep;
    }

  if (http_coop)
    {
      g_free (args->http_coop);
      args->http_coop = http_coop;
    }

  if (http_corp)
    {
      g_free (args->http_corp);
      args->http_corp = http_corp;
    }

  if (http_cors)
    {
      g_free (args->http_cors);
      args->http_cors = http_cors;
    }

  if (ssl_private_key_filename)
    {
      g_free (args->ssl_private_key_filename);
      args->ssl_private_key_filename = ssl_private_key_filename;
    }

  if (ssl_certificate_filename)
    {
      g_free (args->ssl_certificate_filename);
      args->ssl_certificate_filename = ssl_certificate_filename;
    }

  if (dh_params_filename)
    {
      g_free (args->dh_params_filename);
      args->dh_params_filename = dh_params_filename;
    }

  if (unix_socket_path)
    {
      g_free (args->unix_socket_path);
      args->unix_socket_path = unix_socket_path;
    }

  if (gsad_log_config_filename)
    {
      g_free (args->gsad_log_config_filename);
      args->gsad_log_config_filename = gsad_log_config_filename;
    }

  if (gsad_pid_filename)
    {
      g_free (args->gsad_pid_filename);
      args->gsad_pid_filename = gsad_pid_filename;
    }

  if (gsad_static_content_directory)
    {
      g_free (args->gsad_static_content_directory);
      args->gsad_static_content_directory = gsad_static_content_directory;
    }

  if (gsad_address_string)
    {
      g_strfreev (args->gsad_address_string);
      args->gsad_address_string = gsad_address_string;
    }

  return 0;
}

/**
 * @brief Create a new gsad_args_t structure with default values.
 *
 * This function allocates and initializes a new gsad_args_t structure with
 * default values for all fields. The caller is responsible for freeing the
 * allocated memory using gsad_args_free().
 *
 * @return A pointer to the newly created gsad_args_t structure.
 */
gsad_args_t *
gsad_args_new ()
{
  gchar *filename = NULL;
  gsad_args_t *args = g_malloc0 (sizeof (gsad_args_t));
  args->api_only = gsad_env_get_boolean ("GSAD_API_ONLY", FALSE);
  args->client_watch_interval = gsad_env_get_int (
    "GSAD_CLIENT_WATCH_INTERVAL", DEFAULT_CLIENT_WATCH_INTERVAL);
  args->debug_tls = gsad_env_get_int ("GSAD_DEBUG_TLS", 0);
  args->dh_params_filename = gsad_env_get_string ("GSAD_DH_PARAMS", NULL);
  args->do_chroot = gsad_env_get_boolean ("GSAD_DO_CHROOT", FALSE);
  args->drop = gsad_env_get_string ("GSAD_DROP_PRIVILEGES", NULL);
  args->foreground = gsad_env_get_boolean ("GSAD_FOREGROUND", FALSE);
  args->gnutls_priorities =
    gsad_env_get_string ("GSAD_GNUTLS_PRIORITIES", NULL);
  args->gsad_address_string =
    gsad_env_get_string_array ("GSAD_ADDRESS", ",", NULL);
  filename = g_build_filename (GSAD_CONFIG_DIR, "gsad_log.conf", NULL);
  args->gsad_log_config_filename =
    gsad_env_get_string ("GSAD_LOG_CONFIG", filename);
  g_free (filename);
  filename = g_build_filename (GVMD_RUN_DIR, "gvmd.sock", NULL);
  args->manager_unix_socket_path =
    gsad_env_get_string ("GSAD_MANAGER_UNIX_SOCKET", filename);
  g_free (filename);
  args->gsad_pid_filename =
    gsad_env_get_string ("GSAD_PID_FILE", DEFAULT_GSAD_PID_FILE);
  args->gsad_port = gsad_env_get_int ("GSAD_PORT", PORT_NOT_SET);
  args->gsad_static_content_directory = gsad_env_get_string (
    "GSAD_STATIC_CONTENT", DEFAULT_GSAD_STATIC_CONTENT_DIRECTORY);
  args->gsad_redirect_port =
    gsad_env_get_int ("GSAD_REDIRECT_PORT", PORT_NOT_SET);
  args->user_session_limit = gsad_env_get_int ("GSAD_USER_SESSION_LIMIT", 0);
  args->hsts_enabled = gsad_env_get_boolean ("GSAD_HSTS_ENABLED", FALSE);
  args->hsts_max_age =
    gsad_env_get_int ("GSAD_HSTS_MAX_AGE", DEFAULT_GSAD_HSTS_MAX_AGE);
  args->http_cors = gsad_env_get_string ("GSAD_HTTP_CORS", NULL);
  args->http_csp =
    gsad_env_get_string ("GSAD_HTTP_CSP", DEFAULT_GSAD_CONTENT_SECURITY_POLICY);
  args->http_coep = gsad_env_get_string ("GSAD_HTTP_COEP", NULL);
  args->http_coop = gsad_env_get_string ("GSAD_HTTP_COOP", NULL);
  args->http_corp = gsad_env_get_string ("GSAD_HTTP_CORP", NULL);
  args->http_frame_opts =
    gsad_env_get_string ("GSAD_HTTP_FRAME_OPTS", DEFAULT_GSAD_X_FRAME_OPTIONS);
  args->http_only = gsad_env_get_boolean ("GSAD_HTTP_ONLY", FALSE);
  args->ignore_x_real_ip =
    gsad_env_get_boolean ("GSAD_IGNORE_X_REAL_IP", FALSE);
  args->no_redirect = gsad_env_get_boolean ("GSAD_NO_REDIRECT", FALSE);
  args->per_ip_connection_limit = gsad_env_get_int (
    "GSAD_PER_IP_CONNECTION_LIMIT", DEFAULT_PER_IP_CONNECTION_LIMIT);
  args->print_version = FALSE;
  args->secure_cookie = gsad_env_get_boolean ("GSAD_SECURE_COOKIE", FALSE);
  args->ssl_certificate_filename =
    gsad_env_get_string ("GSAD_TLS_CERTIFICATE", DEFAULT_GSAD_TLS_CERTIFICATE);
  args->ssl_private_key_filename =
    gsad_env_get_string ("GSAD_TLS_PRIVATE_KEY", DEFAULT_GSAD_TLS_PRIVATE_KEY);
  args->session_timeout =
    gsad_env_get_int ("GSAD_SESSION_TIMEOUT", DEFAULT_SESSION_TIMEOUT);
  args->unix_socket_group =
    gsad_env_get_string ("GSAD_UNIX_SOCKET_GROUP", NULL);
  args->unix_socket_mode = gsad_env_get_string ("GSAD_UNIX_SOCKET_MODE", NULL);
  args->unix_socket_owner =
    gsad_env_get_string ("GSAD_UNIX_SOCKET_OWNER", NULL);
  args->unix_socket_path = gsad_env_get_string ("GSAD_UNIX_SOCKET", NULL);
  args->verbose = FALSE;
  args->jwt_requested = gsad_env_get_boolean ("GSAD_JWT_REQUESTED", FALSE);
  return args;
}

/**
 * @brief Free a gsad_args_t structure and its associated resources.
 *
 * @param[in] args The gsad_args_t structure to free.
 */
void
gsad_args_free (gsad_args_t *args)
{
  if (args)
    {
      g_free (args->dh_params_filename);
      g_free (args->drop);
      g_free (args->gnutls_priorities);
      if (args->gsad_address_string)
        g_strfreev (args->gsad_address_string);
      g_free (args->gsad_log_config_filename);
      g_free (args->manager_unix_socket_path);
      g_free (args->gsad_pid_filename);
      g_free (args->gsad_static_content_directory);
      g_free (args->http_coep);
      g_free (args->http_coop);
      g_free (args->http_corp);
      g_free (args->http_cors);
      g_free (args->http_csp);
      g_free (args->http_frame_opts);
      g_free (args->ssl_certificate_filename);
      g_free (args->ssl_private_key_filename);
      g_free (args->unix_socket_group);
      g_free (args->unix_socket_mode);
      g_free (args->unix_socket_owner);
      g_free (args->unix_socket_path);

      g_free (args);
    }
}

/**
 * @brief Check if HTTP to HTTPS redirection should be enabled based on the
 * command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if HTTP to HTTPS redirection should be enabled, FALSE otherwise.
 */
gboolean
gsad_args_is_redirect_enabled (const gsad_args_t *args)
{
  return !args->http_only && !args->no_redirect;
}

/**
 * @brief Check if listening on a unix socket should be enabled based on the
 * command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if listening on a unix socket should be enabled, FALSE
 * otherwise.
 */
gboolean
gsad_args_is_unix_socket_enabled (const gsad_args_t *args)
{
  return args->unix_socket_path != NULL;
}

/**
 * @brief Check if HTTPS should be enabled based on the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if HTTPS should be enabled, FALSE otherwise.
 */
gboolean
gsad_args_is_https_enabled (const gsad_args_t *args)
{
  return !args->http_only;
}

/**
 * @brief Check if HTTP Strict-Transport-Security should be enabled based on the
 * command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if HTTP Strict-Transport-Security should be enabled, FALSE
 */
gboolean
gsad_args_is_http_strict_transport_security_enabled (const gsad_args_t *args)
{
  return !args->http_only && args->hsts_enabled;
}

/**
 * @brief Check if the server should run in the foreground based on the
 * command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if the server should run in the foreground, FALSE otherwise.
 */
gboolean
gsad_args_is_run_in_foreground_enabled (const gsad_args_t *args)
{
  return args->foreground;
}

/**
 * @brief Validate the session timeout value.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return 0 if the session timeout is valid, non-zero otherwise.
 */
int
gsad_args_validate_session_timeout (const gsad_args_t *args)
{
  if (args->session_timeout < 0
      || args->session_timeout > GSAD_MAX_SESSION_TIMEOUT)
    {
      g_critical ("%s: timeout needs to be between 0 and %d\n", __func__,
                  GSAD_MAX_SESSION_TIMEOUT);
      return 1;
    }
  return 0;
}

/**
 * @brief Validate a port number.
 *
 * @param[in] port The port number to validate.
 * @param[in] port_name The name of the port (for error messages).
 *
 * @return 0 if the port number is valid, non-zero otherwise.
 */
static int
gsad_validate_port (int port, const char *port_name)
{
  if (port != PORT_NOT_SET && (port < 1 || port > 65535))
    {
      g_critical ("%s: %s port %d needs to be between 1 and 65535\n", __func__,
                  port_name, port);
      return 1;
    }
  return 0;
}

/**
 * @brief Validate the gsad port number.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return 0 if the gsad port number is valid, non-zero otherwise.
 */
int
gsad_args_validate_port (const gsad_args_t *args)
{
  return gsad_validate_port (args->gsad_port, "gsad");
}

/**
 * @brief Validate the redirect port number.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return 0 if the redirect port number is valid, non-zero otherwise.
 */
int
gsad_args_validate_redirect_port (const gsad_args_t *args)
{
  return gsad_validate_port (args->gsad_redirect_port, "redirect port");
}

/**
 * @brief Get the effective port number for gsad to listen on based on the
 * command-line arguments and defaults.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The effective port number for gsad to listen on.
 */
int
gsad_args_get_port (const gsad_args_t *args)
{
  if (args->gsad_port != PORT_NOT_SET)
    return args->gsad_port;
  else
    return args->http_only ? DEFAULT_GSAD_HTTP_PORT : DEFAULT_GSAD_HTTPS_PORT;
}

/**
 * @brief Get the effective redirect port number for HTTP to HTTPS redirection
 * based on the command-line arguments and defaults.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The effective redirect port number for HTTP to HTTPS redirection, or
 * PORT_NOT_SET if redirection is disabled.
 */
int
gsad_args_get_redirect_port (const gsad_args_t *args)
{
  if (gsad_args_is_redirect_enabled (args) == FALSE)
    return PORT_NOT_SET;

  return args->gsad_redirect_port == PORT_NOT_SET ? DEFAULT_GSAD_HTTP_PORT
                                                  : args->gsad_redirect_port;
}

/**
 * @brief Get the effective max-age for the HTTP Strict-Transport-Security
 * header based on the command-line arguments and defaults.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The effective max-age for the HTTP Strict-Transport-Security header.
 */
int
gsad_args_get_http_strict_transport_security_max_age (const gsad_args_t *args)
{
  return args->hsts_max_age >= 0 ? args->hsts_max_age
                                 : DEFAULT_GSAD_HSTS_MAX_AGE;
}

/**
 * @brief Get the effective maximum number of connections per IP address based
 * on the command-line arguments and defaults.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The effective maximum number of connections per IP address.
 */
int
gsad_args_get_per_ip_connection_limit (const gsad_args_t *args)
{
  return args->per_ip_connection_limit >= 0 ? args->per_ip_connection_limit
                                            : DEFAULT_PER_IP_CONNECTION_LIMIT;
}

/**
 * @brief Get the effective client watch interval based on the command-line
 * arguments and defaults.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The effective client watch interval in seconds.
 */
int
gsad_args_get_client_watch_interval (const gsad_args_t *args)
{
  return args->client_watch_interval < 0 ? 0 : args->client_watch_interval;
}

/**
 * @brief Get the configuration filename from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The configuration filename specified in the command-line arguments,
 * or the default configuration filename if not specified. The returned string
 * is owned by the gsad args structure and should not be modified or freed
 * by the caller.
 */
const char *
gsad_args_get_log_config_filename (const gsad_args_t *args)
{
  return args->gsad_log_config_filename;
}

/**
 * @brief Get the PID filename from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The PID filename specified in the command-line arguments, or the
 * default PID filename if not specified. The returned string is owned by the
 * gsad args structure and should not be modified or freed by the caller.
 */
const char *
gsad_args_get_pid_filename (const gsad_args_t *args)
{
  return args->gsad_pid_filename;
}

/**
 * @brief Get the static content directory from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The static content directory specified in the command-line arguments,
 * or the default static content directory if not specified. The returned string
 * is owned by the gsad args structure and should not be modified or freed
 * by the caller.
 */
const gchar *
gsad_args_get_static_content_directory (const gsad_args_t *args)
{
  return args->gsad_static_content_directory;
}

/**
 * @brief Validate the TLS private key file.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return OK if the TLS private key file is readable or not required,
 * ERROR_MISSING_FILENAME if the TLS private key file is not set but required,
 * ERROR_UNREADABLE_FILE if the TLS private key file is required but not
 * readable.
 */
gsad_args_file_validation_result_t
gsad_args_validate_tls_private_key (const gsad_args_t *args)
{
  if (args->http_only)
    {
      return OK;
    }

  if (args->ssl_private_key_filename == NULL
      || g_strcmp0 (args->ssl_private_key_filename, "") == 0)
    {
      g_debug ("%s: TLS private key file is not set\n", __func__);
      return ERROR_MISSING_FILENAME;
    }

  if (!gvm_file_is_readable (args->ssl_private_key_filename))
    {
      g_debug ("%s: Cannot access TLS private key file %s\n", __func__,
               args->ssl_private_key_filename);
      return ERROR_UNREADABLE_FILE;
    }

  return OK;
}

/**
 * @brief Validate the TLS certificate file.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return OK if the TLS certificate file is readable or not required,
 * ERROR_MISSING_FILENAME if the TLS certificate file is not set but required,
 * ERROR_UNREADABLE_FILE if the TLS certificate file is required but not
 * readable.
 */
gsad_args_file_validation_result_t
gsad_args_validate_tls_certificate (const gsad_args_t *args)
{
  if (args->http_only)
    {
      return OK;
    }

  if (args->ssl_certificate_filename == NULL
      || g_strcmp0 (args->ssl_certificate_filename, "") == 0)
    {
      g_debug ("%s: TLS certificate file is not set\n", __func__);
      return ERROR_MISSING_FILENAME;
    }

  if (!gvm_file_is_readable (args->ssl_certificate_filename))
    {
      g_debug ("%s: Cannot access TLS certificate file %s\n", __func__,
               args->ssl_certificate_filename);
      return ERROR_UNREADABLE_FILE;
    }

  return OK;
}

/**
 * @brief Check if version information should be printed based on the
 * command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if printing the version information is enabled, FALSE otherwise.
 */
gboolean
gsad_args_is_print_version_enabled (const gsad_args_t *args)
{
  return args->print_version;
}

/**
 * @brief Check if TLS debugging is enabled based on the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if TLS debugging is enabled, FALSE otherwise.
 */
gboolean
gsad_args_is_debug_tls_enabled (const gsad_args_t *args)
{
  return args->debug_tls > 0;
}

/**
 * @brief Get the session timeout value from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The session timeout value in minutes.
 */
int
gsad_args_get_session_timeout (const gsad_args_t *args)
{
  return args->session_timeout;
}

/**
 * @brief Get the TLS private key filename from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The TLS private key filename specified in the command-line arguments,
 * or the default TLS private key filename if not specified. The returned string
 * is owned by the gsad args structure and should not be modified or freed
 * by the caller.
 */
const gchar *
gsad_args_get_tls_private_key_filename (const gsad_args_t *args)
{
  return args->ssl_private_key_filename;
}

/**
 * @brief Get the TLS certificate filename from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The TLS certificate filename specified in the command-line arguments,
 * or the default TLS certificate filename if not specified. The returned string
 * is owned by the gsad args structure and should not be modified or freed
 * by the caller.
 */
const gchar *
gsad_args_get_tls_certificate_filename (const gsad_args_t *args)
{
  return args->ssl_certificate_filename;
}

/**
 * @brief Get the X-Frame-Options HTTP header value from the command-line
 * arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The X-Frame-Options HTTP header value specified in the command-line
 * arguments, or the default value if not specified. The returned string is
 * owned by the gsad args structure and should not be modified or freed by the
 * caller.
 */
const gchar *
gsad_args_get_http_x_frame_options (const gsad_args_t *args)
{
  return args->http_frame_opts;
}

/**
 * @brief Get the Content-Security-Policy HTTP header value from the
 * command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The Content-Security-Policy HTTP header value specified in the
 * command-line arguments, or the default value if not specified. The returned
 * string is owned by the gsad args structure and should not be modified or
 * freed by the caller.
 */
const gchar *
gsad_args_get_http_content_security_policy (const gsad_args_t *args)
{
  return args->http_csp;
}

/**
 * @brief Get the Cross-Origin Resource Sharing (CORS) allow origin HTTP header
 * value from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The CORS allow origin HTTP header value specified in the command-line
 * arguments, or NULL if not specified. The returned string is owned by the
 * gsad args structure and should not be modified or freed by the caller.
 */
const gchar *
gsad_args_get_http_cors_origin (const gsad_args_t *args)
{
  return args->http_cors;
}

/**
 * @brief Get the Cross-Origin-Embedder-Policy HTTP header
 * value from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The Cross-Origin-Embedder-Policy HTTP header value specified
 * in the command-line arguments, or NULL if not specified.
 * The returned string is owned by the gsad args structure and should not be
 * modified or freed by the caller.
 */
const gchar *
gsad_args_get_http_coep (const gsad_args_t *args)
{
  return args->http_coep;
}

/**
 * @brief Get the Cross-Origin-Opener-Policy HTTP header
 * value from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The Cross-Origin-Opener-Policy HTTP header value specified
 * in the command-line arguments, or NULL if not specified.
 * The returned string is owned by the gsad args structure and should not be
 * modified or freed by the caller.
 */
const gchar *
gsad_args_get_http_coop (const gsad_args_t *args)
{
  return args->http_coop;
}

/**
 * @brief Get the Cross-Origin-Resource-Policy HTTP header
 * value from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The Cross-Origin-Resource-Policy HTTP header value specified
 * in the command-line arguments, or NULL if not specified.
 * The returned string is owned by the gsad args structure and should not be
 * modified or freed by the caller.
 */
const gchar *
gsad_args_get_http_corp (const gsad_args_t *args)
{
  return args->http_corp;
}

/**
 * @brief Get the TLS debug level from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The TLS debug level specified in the command-line arguments, or 0 if
 * not specified.
 */
int
gsad_args_get_tls_debug_level (const gsad_args_t *args)
{
  return args->debug_tls;
}

/**
 * @brief Check if the server should ignore the X-Real-IP header based on the
 * command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if the server should ignore the X-Real-IP header, FALSE
 * otherwise.
 */
gboolean
gsad_args_is_ignore_x_real_ip_enabled (const gsad_args_t *args)
{
  return args->ignore_x_real_ip;
}

/**
 * @brief Check if secure cookies should be enabled based on the command-line
 * arguments.
 *
 * Secure cookies should be enabled if the --secure-cookie flag is set or if
 * HTTPS is enabled, since secure cookies require a secure connection. This
 * function checks both conditions to determine if secure cookies should be
 * enabled.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if secure cookies should be enabled, FALSE otherwise.
 */
gboolean
gsad_args_is_secure_cookie_enabled (const gsad_args_t *args)
{
  return args->secure_cookie || gsad_args_is_https_enabled (args);
}

/**
 * @brief Get the user session limit from the command-line arguments.
 *
 * The user session limit specifies the maximum number of active sessions per
 * user. A value of 0 means unlimited sessions. This function returns the user
 * session limit specified in the command-line arguments, or 0 if the value is
 * negative (which is treated as unlimited).
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The user session limit specified in the command-line arguments, or 0
 * (which is treated as unlimited).
 */
int
gsad_args_get_user_session_limit (const gsad_args_t *args)
{
  return args->user_session_limit >= 0 ? args->user_session_limit : 0;
}

/**
 * @brief Get the list of listen addresses from the command-line arguments.
 *
 * The listen addresses are specified using the --listen option, which can be
 * used multiple times to specify multiple addresses.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return It returns the list of listen addresses specified in the command-line
 * arguments, or NULL if no listen addresses were specified. The returned list
 * is owned by the gsad args structure and should not be modified or freed by
 * the caller.
 *
 */
gchar **
gsad_args_get_listen_addresses (const gsad_args_t *args)
{
  return args->gsad_address_string;
}

/**
 * @brief Get the manager unix socket path from the command-line arguments.
 *
 * The manager unix socket path is specified using the --munix-socket option.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The manager unix socket path specified in the command-line arguments,
 * or NULL if not specified. The returned string is owned by the gsad args
 * structure and should not be modified or freed by the caller.
 */
const gchar *
gsad_args_get_manager_unix_socket_path (const gsad_args_t *args)
{
  return args->manager_unix_socket_path;
}

/**
 * @brief Get the unix socket path from the command-line arguments.
 *
 * The unix socket path is specified using the --unix-socket option.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The unix socket path specified in the command-line arguments, or NULL
 * if not specified. The returned string is owned by the gsad args structure and
 * should not be modified or freed by the caller.
 */
const gchar *
gsad_args_get_unix_socket_path (const gsad_args_t *args)
{
  return args->unix_socket_path;
}

/**
 * @brief Get the unix socket owner from the command-line arguments.
 *
 * The unix socket owner is specified using the --unix-socket-owner option.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The unix socket owner specified in the command-line arguments, or
 * NULL if not specified. The returned string is owned by the gsad args
 * structure and should not be modified or freed by the caller.
 */
const gchar *
gsad_args_get_unix_socket_owner (const gsad_args_t *args)
{
  return args->unix_socket_owner;
}

/**
 * @brief Get the unix socket group from the command-line arguments.
 *
 * The unix socket group is specified using the --unix-socket-group option.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The unix socket group specified in the command-line arguments, or
 * NULL if not specified. The returned string is owned by the gsad args
 * structure and should not be modified or freed by the caller.
 */
const gchar *
gsad_args_get_unix_socket_group (const gsad_args_t *args)
{
  return args->unix_socket_group;
}

/**
 * @brief Get the unix socket mode from the command-line arguments.
 *
 * The unix socket mode is specified using the --unix-socket-mode option.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The unix socket mode specified in the command-line arguments, or NULL
 * if not specified. The returned string is owned by the gsad args structure and
 * should not be modified or freed by the caller.
 */
const gchar *
gsad_args_get_unix_socket_mode (const gsad_args_t *args)
{
  return args->unix_socket_mode;
}

/**
 * @brief Get the Diffie-Hellman parameters filename from the command-line
 * arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The Diffie-Hellman parameters filename specified in the command-line
 * arguments, or NULL if not specified. The returned string is owned by the gsad
 * args structure and should not be modified or freed by the caller.
 */
const gchar *
gsad_args_get_dh_params_filename (const gsad_args_t *args)
{
  return args->dh_params_filename;
}

/**
 * @brief Get the GnuTLS priorities string from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The GnuTLS priorities string specified in the command-line arguments,
 * or NULL if not specified. The returned string is owned by the gsad args
 * structure and should not be modified or freed by the caller.
 */
const gchar *
gsad_args_get_gnutls_priorities (const gsad_args_t *args)
{
  return args->gnutls_priorities;
}

/**
 * @brief Get the drop privileges user from the command-line arguments.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return The drop privileges user specified in the command-line arguments, or
 * NULL if not specified. The returned string is owned by the gsad args
 * structure and should not be modified or freed by the caller.
 */
const gchar *
gsad_args_get_drop_privileges (const gsad_args_t *args)
{
  return args->drop;
}

/**
 * @brief Check if chroot should be enabled based on the command-line arguments.
 *
 * Chroot should be enabled if the --do-chroot flag is set.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if chroot should be enabled, FALSE otherwise.
 */
gboolean
gsad_args_is_chroot_enabled (const gsad_args_t *args)
{
  return args->do_chroot;
}

/**
 * @brief Check if API-only mode should be enabled based on the command-line
 * arguments.
 *
 * API-only mode is enabled if the --api-only flag is set. It disables
 * serving of static content and only serves the API.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if API-only mode should be enabled, FALSE otherwise.
 */
gboolean
gsad_args_is_api_only_enabled (const gsad_args_t *args)
{
  return args->api_only;
}

/**
 * @brief Check if JWT requested from the login response.
 *
 * @param[in] args The parsed command-line arguments.
 *
 * @return TRUE if JWT requested mode should be enabled, FALSE otherwise.
 */
gboolean
gsad_args_is_jwt_requested (const gsad_args_t *args)
{
  return args->jwt_requested;
}
