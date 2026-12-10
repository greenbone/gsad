/* Copyright (C) 2026 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

#include "gsad_http_handler_functions.h"

#include "gsad_credentials.h" /* for gsad_credentials_t and related functions */
#include "gsad_gmp.h"         /* for manager_connect */
#include "gsad_gmp_auth.h"
#include "gsad_http_handler.h"
#include "gsad_i18n.h"       /* for accept_language_to_env_fmt */
#include "gsad_manager.h"    /* for gsad_manager_connect_with_credentials */
#include "gsad_params_mhd.h" /* for params_mhd_add */
#include "gsad_session.h"    /* for gsad_session_logout_user */
#include "gsad_settings.h"
#include "gsad_user_session.h" /* for gsad_user_session_find */
#include "gsad_utils.h"
#include "validator.h" /* for gvm_validate */

#include <gvm/base/networking.h>  /* for INET6_ADDRSTRLEN */
#include <gvm/util/serverutils.h> /* for gvm_connection_t */
#include <stdlib.h>               /* for abort */

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "gsad http handler functions"

#define TOKEN_REGEXP "^[a-z0-9\\-]+$"
#define SLAVE_ID_REGEXP "^[a-z0-9\\-]+$"

/**
 * @brief Validator instance for http params
 */
validator_t http_validator;

/**
 * @brief Check the origin of requests carrying authentication cookies.
 */
static gboolean
auth_cookie_origin_allowed (gsad_http_connection_t *connection)
{
  const gchar *origin =
    MHD_lookup_connection_value (connection, MHD_HEADER_KIND, "Origin");
  const gchar *host =
    MHD_lookup_connection_value (connection, MHD_HEADER_KIND, "Host");
  const gchar *site =
    MHD_lookup_connection_value (connection, MHD_HEADER_KIND, "Sec-Fetch-Site");
  const gchar *cors =
    gsad_settings_get_http_cors_origin (gsad_settings_get_global_settings ());
  gboolean allowed;
  gchar *http_origin, *https_origin, *referer_origin = NULL;

  if (!origin)
    {
      const gchar *referer, *authority, *path;
      if (!site || str_equal (site, "same-origin") || str_equal (site, "none"))
        return TRUE;
      referer =
        MHD_lookup_connection_value (connection, MHD_HEADER_KIND, "Referer");
      if (!referer
          || !(g_str_has_prefix (referer, "http://")
               || g_str_has_prefix (referer, "https://")))
        return FALSE;
      authority = strstr (referer, "://") + 3;
      path = strchr (authority, '/');
      referer_origin =
        path ? g_strndup (referer, path - referer) : g_strdup (referer);
      origin = referer_origin;
    }
  http_origin = g_strdup_printf ("http://%s", host ? host : "");
  https_origin = g_strdup_printf ("https://%s", host ? host : "");
  allowed = (cors && *cors && str_equal (origin, cors))
            || (host
                && (str_equal (origin, http_origin)
                    || str_equal (origin, https_origin)));
  g_free (http_origin);
  g_free (https_origin);
  g_free (referer_origin);
  return allowed;
}

/**
 * @brief A handler for validating the URL of incoming HTTP requests.
 *
 * If the URL is invalid, an error response will be sent and the request handler
 * will be aborted. Otherwise, the next handler in the chain will be called.
 *
 * @param[in] handler_next The next handler in the chain
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL and HTTP method
 * @param[in] data Additional data to pass to the next handler (not used in this
 * handler)
 *
 * @return Result value from the next handler in the chain or MHD_YES if the URL
 * was invalid and an error response was sent.
 */
gsad_http_result_t
gsad_http_handle_validate (gsad_http_handler_t *handler_next,
                           void *handler_data,
                           gsad_http_connection_t *connection,
                           gsad_connection_info_t *con_info, void *data)
{
  const gchar *url = gsad_connection_info_get_url (con_info);

  g_debug ("Validating url %s", url);

  if (gsad_settings_is_jwt_requested (gsad_settings_get_global_settings ())
      && (g_str_has_prefix (url ? url : "", "/refresh_token")
          || g_str_has_prefix (url ? url : "", "/logout")
          || MHD_lookup_connection_value (connection, MHD_COOKIE_KIND,
                                          ACCESS_TOKEN_COOKIE_NAME)
          || MHD_lookup_connection_value (connection, MHD_COOKIE_KIND,
                                          REFRESH_TOKEN_COOKIE_NAME))
      && !auth_cookie_origin_allowed (connection))
    return gsad_http_send_response_for_content (
      connection, "", MHD_HTTP_FORBIDDEN, NULL, GSAD_CONTENT_TYPE_TEXT_HTML,
      NULL, 0);

  /* If called with undefined URL, abort request handler. */
  if (url == NULL || url[0] == '\0')
    {
      gsad_http_send_response_for_content (
        connection, BAD_REQUEST_PAGE, MHD_HTTP_BAD_REQUEST, NULL,
        GSAD_CONTENT_TYPE_TEXT_HTML, NULL, 0);
      return MHD_YES;
    }

  /* Prevent guest link from leading to URL redirection. */
  if (url && (url[0] == '/') && (url[1] == '/'))
    {
      gsad_http_send_response_for_content (
        connection, BAD_REQUEST_PAGE, MHD_HTTP_BAD_REQUEST, NULL,
        GSAD_CONTENT_TYPE_TEXT_HTML, NULL, 0);
      return MHD_YES;
    }

  /* Many Glib functions require valid UTF-8. */
  if (url && (g_utf8_validate (url, -1, NULL) == FALSE))
    {
      gsad_http_send_response_for_content (
        connection, UTF8_ERROR_PAGE ("URL"), MHD_HTTP_BAD_REQUEST, NULL,
        GSAD_CONTENT_TYPE_TEXT_HTML, NULL, 0);
      return MHD_YES;
    }

  return gsad_http_handler_call (handler_next, connection, con_info, data);
}

/**
 * @brief Handler for validating the HTTP method of incoming requests.
 *
 * It only accepts GET and POST methods. If the method is not accepted, an error
 * response will be sent and the request handler will be aborted. Otherwise, the
 * next handler in the chain will be called.
 *
 * @param[in] handler_next The next handler in the chain
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL and HTTP method
 * @param[in] data Additional data to pass to the next handler (not used in this
 * handler)
 *
 * @return Result value from the next handler in the chain or MHD_YES if the
 * method was invalid and an error response was sent.
 */
gsad_http_result_t
gsad_http_handle_invalid_method (gsad_http_handler_t *handler_next,
                                 void *handler_data,
                                 gsad_http_connection_t *connection,
                                 gsad_connection_info_t *con_info, void *data)
{
  /* Only accept GET and POST methods and send ERROR_PAGE in other cases. */
  if (con_info == NULL
      || (gsad_connection_info_get_method_type (con_info) != METHOD_TYPE_GET
          && gsad_connection_info_get_method_type (con_info)
               != METHOD_TYPE_POST))
    {
      gsad_http_send_response_for_content (
        connection, ERROR_PAGE, MHD_HTTP_METHOD_NOT_ALLOWED, NULL,
        GSAD_CONTENT_TYPE_TEXT_HTML, NULL, 0);
      return MHD_YES;
    }

  return gsad_http_handler_call (handler_next, connection, con_info, data);
}

/**
 * @brief Internal function for getting the JWT token from the connection.
 *
 * @param[in] connection The HTTP connection for which the request was made
 *
 * @return The JWT from the connection or NULL if the token is not present or
 * invalid
 */
static const gchar *
gsad_http_get_jwt_from_connection (gsad_http_connection_t *connection)
{
  const gchar *bearer =
    MHD_lookup_connection_value (connection, MHD_HEADER_KIND, "Authorization");
  if (bearer && g_str_has_prefix (bearer, "Bearer "))
    {
      return bearer + strlen ("Bearer ");
    }
  if (gsad_settings_is_jwt_requested (gsad_settings_get_global_settings ()))
    return MHD_lookup_connection_value (connection, MHD_COOKIE_KIND,
                                        ACCESS_TOKEN_COOKIE_NAME);
  return NULL;
}

/**
 * @brief Internal function for getting the session cookie from the connection.
 *
 * @param[in] connection The HTTP connection for which the request was made
 *
 * @return The session cookie from the connection or NULL if the session cookie
 * is not present or invalid
 */
static const gchar *
gsad_http_get_session_cookie_from_connection (
  gsad_http_connection_t *connection)
{
  return MHD_lookup_connection_value (connection, MHD_COOKIE_KIND,
                                      SID_COOKIE_NAME);
}

/**
 * @brief Internal function for getting user information from the connection.
 *
 * @param[in] connection The HTTP connection for which the request was made
 * @param[out] user The user information retrieved from the connection
 *
 * @return 0 on success, otherwise an error code indicating the type of error
 * that occurred while getting the user information.
 */
static int
gsad_http_get_user_from_connection (gsad_http_connection_t *connection,
                                    gsad_connection_info_t *con_info,
                                    gsad_user_t **user)
{
  const gchar *cookie;
  const gchar *token;
  gchar client_address[INET6_ADDRSTRLEN];
  params_t *params = gsad_connection_info_get_params (con_info);

  token = params_value (params, "token");
  if (token == NULL)
    {
      return USER_BAD_MISSING_TOKEN;
    }

  if (gvm_validate (http_validator, "token", token))
    {
      return USER_BAD_MISSING_TOKEN;
    }

  cookie = gsad_http_get_session_cookie_from_connection (connection);
  if (gvm_validate (http_validator, "token", cookie))
    {
      return USER_BAD_MISSING_COOKIE;
    }

  if (gsad_http_get_client_address (connection, client_address))
    {
      return USER_IP_ADDRESS_MISSMATCH;
    }

  return gsad_user_session_find (cookie, token, client_address, user);
}

/**
 * @brief Handler for getting user information for incoming HTTP requests.
 *
 * This handler gets user information from the connection and passes it to the
 * next handler in the chain. If the user is not logged in, NULL will be passed
 * to the next handler.
 *
 * @param[in] handler_next The next handler in the chain
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data Additional data to pass to the next handler (not used in this
 * handler)
 *
 * @return Result value from the next handler in the chaing
 */
gsad_http_result_t
gsad_http_handle_get_user (gsad_http_handler_t *handler_next,
                           void *handler_data,
                           gsad_http_connection_t *connection,
                           gsad_connection_info_t *con_info, void *data)
{
  gsad_user_t *user = NULL;
  gsad_http_get_user_from_connection (connection, con_info, &user);
  return gsad_http_handler_call (handler_next, connection, con_info, user);
}

/**
 * @brief Handler for setting up user information for incoming HTTP requests.
 *
 * This handler gets user information from the connection and passes it to the
 * next handler in the chain. If the user is not logged in, it sends a
 * reauthentication response.
 *
 * @param[in] handler_next The next handler in the chain
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data Additional data to pass to the next handler (not used in this
 * handler)
 *
 * @return Result value from the next handler in the chain or MHD_NO if an error
 * occurred while getting the user information or sending the reauthentication
 * response.
 */
gsad_http_result_t
gsad_http_handle_setup_user (gsad_http_handler_t *handler_next,
                             void *handler_data,
                             gsad_http_connection_t *connection,
                             gsad_connection_info_t *con_info, void *data)
{
  int ret;
  int http_response_code = MHD_HTTP_OK;
  gsad_authentication_reason_t auth_reason;

  gsad_user_t *user;

  ret = gsad_http_get_user_from_connection (connection, con_info, &user);

  if (ret == USER_GMP_DOWN)
    {
      return gsad_http_send_reauthentication (
        connection, MHD_HTTP_SERVICE_UNAVAILABLE, GMP_SERVICE_DOWN);
    }

  const gchar *url = gsad_connection_info_get_url (con_info);

  if ((ret == USER_EXPIRED_TOKEN) || (ret == USER_BAD_MISSING_COOKIE)
      || (ret == USER_BAD_MISSING_TOKEN) || (ret == USER_IP_ADDRESS_MISSMATCH))
    {
      if (ret == USER_EXPIRED_TOKEN)
        {
          if (strncmp (url, LOGOUT_URL, strlen (LOGOUT_URL)))
            http_response_code = MHD_HTTP_UNAUTHORIZED;
          else
            http_response_code = MHD_HTTP_BAD_REQUEST;
        }
      else
        http_response_code = MHD_HTTP_UNAUTHORIZED;

      auth_reason =
        (ret == USER_EXPIRED_TOKEN)
          ? (strncmp (url, LOGOUT_URL, strlen (LOGOUT_URL)) ? SESSION_EXPIRED
                                                            : LOGOUT_ALREADY)
          : ((ret == USER_BAD_MISSING_COOKIE) ? BAD_MISSING_COOKIE
                                              : BAD_MISSING_TOKEN);

      return gsad_http_send_reauthentication (connection, http_response_code,
                                              auth_reason);
    }

  if (ret)
    {
      g_warning ("%s: unexpected auth error %d", __func__, ret);
      return gsad_http_send_reauthentication (connection, MHD_HTTP_UNAUTHORIZED,
                                              UNKNOWN_ERROR);
    }

  g_debug ("Setting up user %s\n", gsad_user_get_username (user));

  return gsad_http_handler_call (handler_next, connection, con_info, user);
}

/**
 * @brief Handler for setting up user credentials for incoming HTTP requests.
 *
 * It takes the user information from the previous handler, creates credentials
 * for that user, and passes the credentials to the next handler in the chain.
 * If there is an error while setting up the credentials, it sends an
 * appropriate HTTP response.
 *
 * @param[in] handler_next The next handler in the chain
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data The user information passed from the previous handler
 * (requires the gsad_http_handle_get_user handler to be called before this
 * handler in the handler chain)
 *
 * @return Result value from the next handler in the chain
 */
gsad_http_result_t
gsad_http_handle_setup_credentials (gsad_http_handler_t *handler_next,
                                    void *handler_data,
                                    gsad_http_connection_t *connection,
                                    gsad_connection_info_t *con_info,
                                    void *data)
{
  gsad_user_t *user = (gsad_user_t *) data;
  const gchar *jwt = gsad_http_get_jwt_from_connection (connection);

  if (!user && !jwt)
    {
      return gsad_http_send_reauthentication (connection, MHD_HTTP_UNAUTHORIZED,
                                              MISSING_CREDENTIALS);
    }

  gsad_credentials_t *credentials = gsad_credentials_new ();

  gsad_credentials_set_user (credentials, user);
  gsad_credentials_set_jwt (credentials, jwt);
  gsad_user_free (user);

  return gsad_http_handler_call (handler_next, connection, con_info,
                                 credentials);
}

/**
 * @brief Rotate tokens or revoke the current login session using cookies.
 */
static gsad_http_result_t
handle_auth_tokens (gsad_http_connection_t *connection, gboolean logout)
{
  const gchar *access = MHD_lookup_connection_value (
    connection, MHD_COOKIE_KIND, ACCESS_TOKEN_COOKIE_NAME);
  const gchar *refresh = MHD_lookup_connection_value (
    connection, MHD_COOKIE_KIND, REFRESH_TOKEN_COOKIE_NAME);
  gsad_command_response_data_t *response_data =
    gsad_command_response_data_new ();
  gchar *new_access = NULL, *new_refresh = NULL;
  time_t expiration = 0;
  gchar *body;
  int ret, status;
  const gchar *renew_value =
    MHD_lookup_connection_value (connection, MHD_GET_ARGUMENT_KIND, "renew");
  gboolean renew = renew_value == NULL || strcmp (renew_value, "0");

  if (!logout && renew_value && strcmp (renew_value, "0")
      && strcmp (renew_value, "1"))
    {
      gsad_command_response_data_set_status_code (response_data,
                                                  MHD_HTTP_BAD_REQUEST);
      return gsad_http_create_response (connection, g_strdup (""),
                                        response_data, NULL);
    }
  if (logout)
    ret = logout_tokens_gmp (access, refresh);
  else
    ret = refresh_tokens_gmp (access, refresh, renew, &new_access, &new_refresh,
                              &expiration);

  if (ret == 0)
    status = MHD_HTTP_OK;
  else if (ret == 2)
    status = MHD_HTTP_UNAUTHORIZED;
  else if (ret == 3 || ret == 4)
    status = MHD_HTTP_SERVICE_UNAVAILABLE;
  else
    status = MHD_HTTP_INTERNAL_SERVER_ERROR;
  gsad_command_response_data_set_status_code (response_data, status);
  gsad_command_response_data_set_content_type (response_data,
                                               GSAD_CONTENT_TYPE_APP_XML);
  if (ret == 0 && !logout)
    {
      gsad_credentials_t *credentials = gsad_credentials_new ();
      gsad_credentials_set_jwt (credentials, new_access);
      gsad_command_response_data_set_auth_tokens (response_data, new_access,
                                                  new_refresh, expiration);
      gchar *metadata = g_strdup_printf (
        "<duration>%ld</duration>"
        "<refresh_token_expiration_time>%ld</refresh_token_expiration_time>",
        expiration - time (NULL), expiration);
      body = gsad_http_create_envelope (credentials, metadata, response_data);
      gsad_credentials_free (credentials);
    }
  else
    {
      if (logout || ret == 0 || ret == 2)
        gsad_command_response_data_set_auth_tokens (response_data, "", "", 0);
      body = g_strdup ("");
    }
  g_free (new_access);
  g_free (new_refresh);
  return gsad_http_create_response (connection, body, response_data,
                                    logout ? REMOVE_SID : NULL);
}

/**
 * @brief Handle POST /refresh_token in JWT mode.
 */
gsad_http_result_t
gsad_http_handle_refresh_token (gsad_http_handler_t *handler_next,
                                void *handler_data,
                                gsad_http_connection_t *connection,
                                gsad_connection_info_t *con_info, void *data)
{
  return handle_auth_tokens (connection, FALSE);
}

/**
 * @brief Handler for processing logout requests
 *
 * @param[in] handler_next The next handler in the chain (not used in this
 * handler)
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data The user making the logout request (requires the
 * gsad_http_handle_get_user and gsad_http_handle_setup_user handlers to be
 * called before this handler in the handler chain)
 *
 * @return MHD_YES after processing the logout request or MHD_NO if an error
 * occurred
 */
gsad_http_result_t
gsad_http_handle_logout (gsad_http_handler_t *handler_next, void *handler_data,
                         gsad_http_connection_t *connection,
                         gsad_connection_info_t *con_info, void *data)
{
  if (gsad_settings_is_jwt_requested (gsad_settings_get_global_settings ()))
    return handle_auth_tokens (connection, TRUE);

  gsad_user_t *user = (gsad_user_t *) data;

  if (user)
    {
      gsad_session_logout_user (user);

      g_debug ("Logged out user %s\n", gsad_user_get_username (user));

      gsad_user_free (user);
    }
  return gsad_http_send_response_for_content (
    connection, "", MHD_HTTP_OK, REMOVE_SID, GSAD_CONTENT_TYPE_TEXT_HTML, NULL,
    0);
}

gsad_http_result_t
gsad_http_handle_login (gsad_http_handler_t *handler_next, void *handler_data,
                        gsad_http_connection_t *connection,
                        gsad_connection_info_t *con_info, void *data)
{
  params_t *params = gsad_connection_info_get_params (con_info);
  gsad_command_response_data_t *response_data =
    gsad_command_response_data_new ();
  char client_address[INET6_ADDRSTRLEN];

  params_mhd_validate (params);

  if (gsad_http_get_client_address (connection, client_address))
    {
      gsad_http_send_response_for_content (
        connection, UTF8_ERROR_PAGE ("'X-Real-IP' header"),
        MHD_HTTP_BAD_REQUEST, NULL, GSAD_CONTENT_TYPE_TEXT_HTML, NULL, 0);
      gsad_command_response_data_free (response_data);
      return MHD_YES;
    }
  return login (connection, params, response_data, client_address);
}
/**
 * @brief Handler for processing /gmp GET requests
 *
 * @param[in] handler_next The next handler in the chain (not used in this
 * handler)
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data The credentials of the user making the request (requires the
 * gsad_http_handle_setup_credentials handler to be called before this handler
 * in the handler chain)
 *
 * @return MHD_YES after processing the request or MHD_NO if an error occurred
 */
gsad_http_result_t
gsad_http_handle_gmp_get (gsad_http_handler_t *handler_next, void *handler_data,
                          gsad_http_connection_t *connection,
                          gsad_connection_info_t *con_info, void *data)
{
  /* URL requests to run GMP command. */
  gsad_credentials_t *credentials = (gsad_credentials_t *) data;

  int ret = exec_gmp_get (connection, con_info, credentials);

  gsad_credentials_free (credentials);
  return ret;
}

/**
 * @brief Handler for processing /gmp POST requests
 *
 * @param[in] handler_next The next handler in the chain (not used in this
 * handler)
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data Additional data passed to the handler (not used in this
 * handler)
 *
 * @return MHD_YES after processing the request or MHD_NO if an error occurred
 */
gsad_http_result_t
gsad_http_handle_gmp_post (gsad_http_handler_t *handler_next,
                           void *handler_data,
                           gsad_http_connection_t *connection,
                           gsad_connection_info_t *con_info, void *data)
{
  gsad_credentials_t *credentials = (gsad_credentials_t *) data;
  int ret = exec_gmp_post (connection, con_info, credentials);
  gsad_credentials_free (credentials);
  return ret;
}

/**
 * @brief Serve the system report
 *
 * @param[in] handler_next The next handler in the chain (not used in this
 * handler)
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data The credentials of the user making the request (requires the
 * gsad_http_handle_setup_credentials handler to be called before this handler
 * in the handler chain)
 *
 * @return MHD_YES after sending the response or MHD_NO if an error occurred
 * while sending the response
 */
gsad_http_result_t
gsad_http_handle_system_report (gsad_http_handler_t *handler_next,
                                void *handler_data,
                                gsad_http_connection_t *connection,
                                gsad_connection_info_t *con_info, void *data)
{
  params_t *params = params_new ();
  gsad_credentials_t *credentials = (gsad_credentials_t *) data;
  const gchar *url = gsad_connection_info_get_url (con_info);
  const char *slave_id;
  gchar *res;
  gvm_connection_t con;
  gsad_command_response_data_t *response_data;

  g_debug ("Request for system report url %s", url);

  MHD_get_connection_values (connection, MHD_GET_ARGUMENT_KIND, params_mhd_add,
                             params);

  params_mhd_validate (params);

  slave_id =
    MHD_lookup_connection_value (connection, MHD_GET_ARGUMENT_KIND, "slave_id");

  if (slave_id && gvm_validate (http_validator, "slave_id", slave_id))
    {
      gsad_credentials_free (credentials);
      g_warning ("%s: failed to validate slave_id, dropping request", __func__);
      return MHD_NO;
    }

  response_data = gsad_command_response_data_new ();

  /* Connect to manager */
  switch (gsad_manager_connect_with_credentials (&con, credentials))
    {
    case 0: /* success */
      res = get_system_report_gmp_from_url (
        &con, credentials, &url[0] + strlen ("/system_report/"), params,
        response_data);
      gvm_connection_close (&con);
      if (res == NULL)
        {
          g_info ("%s: failed to get system report for sensor %s", __func__,
                  slave_id);
          gsad_command_response_data_set_status_code (
            response_data, MHD_HTTP_INTERNAL_SERVER_ERROR);
          res = gsad_http_create_gsad_message (
            credentials,
            "An internal error occurred. "
            "Diagnostics: Could not receive the system report. ",
            response_data);
        }
      break;
    case 1: /* manager closed connection */
      gsad_command_response_data_set_status_code (
        response_data, MHD_HTTP_INTERNAL_SERVER_ERROR);
      res = gsad_http_create_gsad_message (
        credentials,
        "An internal error occurred. "
        "Diagnostics: Failure to connect to manager daemon. "
        "Manager daemon doesn't respond.",
        response_data);
      break;
    case 2: /* authentication failed */
      gsad_command_response_data_free (response_data);
      gsad_credentials_free (credentials);
      return gsad_http_send_reauthentication (connection, MHD_HTTP_UNAUTHORIZED,
                                              LOGIN_FAILED);

      break;
    case 3: /* timeout */
      gsad_command_response_data_set_status_code (
        response_data, MHD_HTTP_INTERNAL_SERVER_ERROR);
      res = gsad_http_create_gsad_message (
        credentials,
        "An internal error occurred. "
        "Diagnostics: Failure to connect to manager daemon. "
        "Timeout while waiting for manager response.",
        response_data);
      break;
    case 4: /* failed to connect to manager */
      gsad_command_response_data_set_status_code (
        response_data, MHD_HTTP_INTERNAL_SERVER_ERROR);
      res = gsad_http_create_gsad_message (
        credentials,
        "An internal error occurred. "
        "Diagnostics: Failure to connect to manager daemon. "
        "Could not open a connection.",
        response_data);
      break;
    default:
      gsad_command_response_data_set_status_code (
        response_data, MHD_HTTP_INTERNAL_SERVER_ERROR);
      res = gsad_http_create_gsad_message (
        credentials,
        "An internal error occurred. "
        "Diagnostics: Failure to connect to manager daemon. "
        "Unknown error.",
        response_data);
      break;
    }

  if (res == NULL)
    {
      gsad_credentials_free (credentials);
      g_warning ("%s: failed to get system reports, dropping request",
                 __func__);
      gsad_command_response_data_free (response_data);
      return MHD_NO;
    }

  gsad_credentials_free (credentials);

  return gsad_http_create_response (connection, res, response_data, NULL);
}

/**
 * @brief Serve the index.html page for the requested URL.
 *
 * @param[in] handler_next The next handler in the chain (not used in this
 * handler)
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data Additional data passed to the handler (not used in this
 * handler)
 *
 * @return MHD_YES after sending the response or MHD_NO if an error occurred
 * while sending the response
 */
gsad_http_result_t
gsad_http_handle_index (gsad_http_handler_t *handler_next, void *handler_data,
                        gsad_http_connection_t *connection,
                        gsad_connection_info_t *con_info, void *data)
{
  gsad_http_response_t *response;
  gsad_command_response_data_t *response_data;

  response_data = gsad_command_response_data_new ();
  gsad_command_response_data_set_allow_caching (response_data, FALSE);

  const gchar *url = gsad_connection_info_get_url (con_info);

  g_debug ("Returning index page for url %s", url);

  response = gsad_http_create_file_content_response (
    connection, url, "index.html", response_data);
  return gsad_http_send_response (connection, response, response_data, NULL);
}

/**
 * @brief Handler for serving static files based on the requested URL.
 *
 * If the file is not found, a 404 response with the index.html page will be
 * sent. Otherwise, the file content will be served with appropriate headers.
 * The next handler in the chain will not be called, as this handler handles the
 * request completely.
 *
 * @param[in] handler_next The next handler in the chain (not used in this
 * handler)
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data Additional data passed to the handler (not used in this
 * handler)
 *
 * @return MHD_YES after sending the response or MHD_NO if an error occurred
 * while sending the response
 */
gsad_http_result_t
gsad_http_handle_static_file (gsad_http_handler_t *handler_next,
                              void *handler_data,
                              gsad_http_connection_t *connection,
                              gsad_connection_info_t *con_info, void *data)
{
  gchar *path;
  gsad_http_response_t *response;
  char *default_file = "index.html";
  gsad_command_response_data_t *response_data;
  const gchar *url = gsad_connection_info_get_url (con_info);

  /** @todo validation, URL length restriction (allows you to view ANY
   *       file that the user running the gsad might look at!) */
  /** @todo use glibs path functions */
  /* Attempt to prevent disclosing non-gsa content. */
  if (strstr (url, ".."))
    path = g_strconcat (default_file, NULL);
  else
    {
      /* Ensure that url is relative. */
      const char *relative_url = url;
      if (*url == '/')
        relative_url = url + 1;
      path = g_strconcat (relative_url, NULL);
    }

  g_debug ("Requesting url %s for static path %s", url, path);

  response_data = gsad_command_response_data_new ();
  gsad_command_response_data_set_allow_caching (response_data, TRUE);

  response = gsad_http_create_file_content_response (connection, url, path,
                                                     response_data);

  g_free (path);

  return gsad_http_send_response (connection, response, response_data, NULL);
}

/**
 * @brief Handler for serving static content based on the requested URL.
 *
 * @param[in] handler_next The next handler in the chain (not used in this
 * handler)
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data Additional data passed to the handler (not used in this
 * handler)
 *
 * @return MHD_YES after sending the response or MHD_NO if an error occurred
 * while sending the response
 */
gsad_http_result_t
gsad_http_handle_static_content (gsad_http_handler_t *handler_next,
                                 void *handler_data,
                                 gsad_http_connection_t *connection,
                                 gsad_connection_info_t *con_info, void *data)
{
  gchar *path;
  gsad_http_response_t *response;
  char *default_file = "index.html";
  gsad_command_response_data_t *response_data;
  const gchar *url = gsad_connection_info_get_url (con_info);

  /** @todo validation, URL length restriction (allows you to view ANY
   *       file that the user running the gsad might look at!) */
  /** @todo use glibs path functions */
  /* Attempt to prevent disclosing non-gsa content. */
  if (strstr (url, ".."))
    path = g_strconcat (default_file, NULL);
  else
    {
      /* Ensure that url is relative. */
      const char *relative_url = url;
      if (*url == '/')
        relative_url = url + 1;
      path = g_strconcat (relative_url, NULL);
    }

  g_debug ("Requesting url %s for static content %s", url, path);

  if (g_file_test (path, (G_FILE_TEST_IS_DIR)))
    {
      if (url[strlen (url) - 1] != '/')
        {
          g_debug ("Redirecting to %s/", url);
          gchar *new_url = g_strconcat (url, "/", NULL);
          response =
            MHD_create_response_from_buffer (0, NULL, MHD_RESPMEM_PERSISTENT);
          MHD_add_response_header (response, "Location", new_url);
          response_data = gsad_command_response_data_new ();
          gsad_command_response_data_set_status_code (
            response_data, MHD_HTTP_MOVED_PERMANENTLY);
          g_free (path);
          g_free (new_url);
          return gsad_http_send_response (connection, response, response_data,
                                          NULL);
        }

      gchar *old_path = path;
      path = g_strconcat (path, "/", default_file, NULL);
      g_free (old_path);
    }

  response_data = gsad_command_response_data_new ();
  gsad_command_response_data_set_allow_caching (response_data, TRUE);

  response = gsad_http_create_file_content_response (connection, url, path,
                                                     response_data);

  g_free (path);

  return gsad_http_send_response (connection, response, response_data, NULL);
}

/**
 * @brief Handler for serving static config.js files.
 *
 * @param[in] handler_next The next handler in the chain (not used in this
 * handler)
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data Additional data passed to the handler (not used in this
 * handler)
 *
 * @return MHD_YES after sending the response or MHD_NO if an error occurred
 * while sending the response
 */
gsad_http_result_t
gsad_http_handle_static_config (gsad_http_handler_t *handler_next,
                                void *handler_data,
                                gsad_http_connection_t *connection,
                                gsad_connection_info_t *con_info, void *data)
{
  gchar *path;
  gsad_http_response_t *response;
  gsad_command_response_data_t *response_data;
  const gchar *url = gsad_connection_info_get_url (con_info);

  /* Ensure that url is relative. */
  const char *relative_url = url;
  if (*url == '/')
    {
      relative_url = url + 1;
    }
  path = g_strconcat (relative_url, NULL);

  g_debug ("Requesting url %s for static config path %s", url, path);

  response_data = gsad_command_response_data_new ();

  // don't cache config file
  gsad_command_response_data_set_allow_caching (response_data, FALSE);

  if (g_file_test (path, G_FILE_TEST_EXISTS))
    {
      response = gsad_http_create_file_content_response (connection, url, path,
                                                         response_data);
      g_free (path);
      return gsad_http_send_response (connection, response, response_data,
                                      NULL);
    }

  g_free (path);

  // send empty config
  gsad_command_response_data_set_status_code (response_data, MHD_HTTP_OK);
  return gsad_http_create_response (connection, g_strdup (""), response_data,
                                    NULL);
}

/**
 * @brief Handler for returning a 404 Not Found response
 *
 * @param[in] handler_next The next handler in the chain (not used in this
 * handler)
 * @param[in] handler_data Data associated with this handler (not used in this
 * handler)
 * @param[in] connection The HTTP connection for which the request was made
 * @param[in] con_info Information about the HTTP connection, including the
 * requested URL
 * @param[in] data Additional data passed to the handler (not used in this
 * handler)
 *
 * @return MHD_YES after sending the response or MHD_NO if an error occurred
 * while sending the response
 */
gsad_http_result_t
gsad_http_handle_not_found (gsad_http_handler_t *handler_next,
                            void *handler_data,
                            gsad_http_connection_t *connection,
                            gsad_connection_info_t *con_info, void *data)
{
  const gchar *url = gsad_connection_info_get_url (con_info);

  g_debug ("Returning not found for url %s", url);

  gsad_command_response_data_t *response_data =
    gsad_command_response_data_new ();
  gsad_http_response_t *response =
    gsad_http_create_not_found_response (response_data);
  return gsad_http_send_response (connection, response, response_data, NULL);
}

/**
 * @brief Initialize the basic HTTP parameter validator.
 */
void
gsad_http_init_validator (void)
{
  http_validator = gvm_validator_new ();
  gvm_validator_add (http_validator, "slave_id", SLAVE_ID_REGEXP);
  gvm_validator_add (http_validator, "token", TOKEN_REGEXP);
}

/**
 * @brief Clean up the basic HTTP parameter validator.
 */
void
gsad_http_cleanup_validator (void)
{
  gvm_validator_free (http_validator);
}
