/* Copyright (C) 2016-2021 Greenbone AG
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * @file gsad_http.c
 * @brief HTTP handling
 */

#include "gsad_http.h"

#include "gsad_base.h"         /* for ctime_r_strip_newline */
#include "gsad_i18n.h"         /* for accept_language_to_env_fmt */
#include "gsad_params_mhd.h"   /* for params_mhd_append */
#include "gsad_settings.h"     /* for gsad_settings_get_global_settings */
#include "gsad_user_session.h" /* for gsad_user_session_timeout */
#include "gsad_utils.h"        /* for str_equal */

#include <assert.h>              /* for asset */
#include <gvm/base/networking.h> /* for sockaddr_as_str */
#include <gvm/util/fileutils.h>  /* for gvm_file_exists */
#include <gvm/util/xmlutils.h>   /* for xml_string_append */
#include <locale.h>              /* for setlocale */
#include <stdlib.h>              /* for abort */
#include <string.h>              /* for strcmp */
#include <sys/stat.h>            /* struct stat */
#include <sys/types.h>
#include <unistd.h>

#undef G_LOG_DOMAIN
/**
 * @brief GLib log domain.
 */
#define G_LOG_DOMAIN "gsad http"

/**
 * @brief Internal function to attach expired SID cookie to response.
 *
 * @param[in]  response  Response.
 *
 * @return MHD_NO in case of problems. MHD_YES if all is OK.
 */
static gsad_http_result_t
gsad_http_remove_sid (gsad_http_response_t *response)
{
  int ret;
  gchar *value;
  gchar *locale;
  char expires[EXPIRES_LENGTH + 1];
  struct tm expire_time_broken;
  time_t expire_time;
  gsad_settings_t *gsad_global_settings = gsad_settings_get_global_settings ();

  /* Set up the expires param. */
  locale = g_strdup (setlocale (LC_ALL, NULL));
  setlocale (LC_ALL, "C");

  expire_time = time (NULL);
  if (localtime_r (&expire_time, &expire_time_broken) == NULL)
    abort ();
  ret = strftime (expires, EXPIRES_LENGTH, "%a, %d %b %Y %T GMT",
                  &expire_time_broken);
  if (ret == 0)
    abort ();

  setlocale (LC_ALL, locale);
  g_free (locale);

  /* Add the cookie.
   *
   * Tim Brown's suggested cookie included a domain attribute.  How would
   * we get the domain in here?  Maybe a --domain option. */

  value = g_strdup_printf (
    SID_COOKIE_NAME "=0; expires=%s; path=/; %sHTTPonly; SameSite=strict",
    expires,
    (gsad_settings_enable_secure_cookie (gsad_global_settings) ? "secure; "
                                                               : ""));
  ret = MHD_add_response_header (response, "Set-Cookie", value);
  g_free (value);
  return ret;
}

/**
 * @brief Internal function to attach SID cookie to a response, resetting
 * "expire" arg.
 *
 * @param[in]  response  Response.
 * @param[in]  sid       Session ID.
 *
 * @return MHD_NO in case of problems. MHD_YES if all is OK.
 */
static gsad_http_result_t
gsad_http_attach_sid (gsad_http_response_t *response, const char *sid)
{
  int ret, timeout;
  gchar *value;
  gchar *locale;
  char expires[EXPIRES_LENGTH + 1];
  struct tm expire_time_broken;
  time_t now, expire_time;
  gchar *tz;
  gsad_settings_t *gsad_global_settings = gsad_settings_get_global_settings ();

  /* Set up the expires param. */

  /* Store current TZ, switch to GMT. */
  tz = getenv ("TZ") ? g_strdup (getenv ("TZ")) : NULL;
  if (setenv ("TZ", "GMT", 1) == -1)
    {
      g_critical ("%s: failed to set TZ\n", __func__);
      g_free (tz);
      exit (EXIT_FAILURE);
    }
  tzset ();

  locale = g_strdup (setlocale (LC_ALL, NULL));
  setlocale (LC_ALL, "C");

  timeout = gsad_settings_get_session_timeout (gsad_global_settings) * 60 + 30;

  now = time (NULL);
  expire_time = now + timeout;
  if (localtime_r (&expire_time, &expire_time_broken) == NULL)
    abort ();
  ret = strftime (expires, EXPIRES_LENGTH, "%a, %d %b %Y %T GMT",
                  &expire_time_broken);
  if (ret == 0)
    abort ();

  setlocale (LC_ALL, locale);
  g_free (locale);

  /* Revert to stored TZ. */
  if (tz)
    {
      if (setenv ("TZ", tz, 1) == -1)
        {
          g_warning ("%s: Failed to switch to original TZ", __func__);
          g_free (tz);
          exit (EXIT_FAILURE);
        }
    }
  else
    unsetenv ("TZ");
  g_free (tz);

  /* Add the cookie.
   *
   * Tim Brown's suggested cookie included a domain attribute.  How would
   * we get the domain in here?  Maybe a --domain option. */

  value = g_strdup_printf (
    SID_COOKIE_NAME
    "=%s; expires=%s; max-age=%d; path=/; %sHTTPonly; SameSite=strict",
    sid, expires, timeout,
    (gsad_settings_enable_secure_cookie (gsad_global_settings) ? "secure; "
                                                               : ""));
  ret = MHD_add_response_header (response, "Set-Cookie", value);
  g_free (value);
  return ret;
}

/**
 * Internal function to attach or remove session id
 *
 * If sid is "0" the session id will be removed. Otherwise if the sid is not
 * NULL the sid will be attached to the response.
 *
 * @param[in]  response  HTTP response
 * @param[in]  sid       Session ID
 *
 * @return MHD_YES on success, MHD_NO on failure
 */
static gsad_http_result_t
gsad_http_attach_remove_sid (gsad_http_response_t *response, const gchar *sid)
{
  if (sid)
    {
      if (str_equal (sid, REMOVE_SID))
        {
          if (gsad_http_remove_sid (response) == MHD_NO)
            {
              MHD_destroy_response (response);
              g_warning ("%s: failed to remove SID, dropping request",
                         __func__);
              return MHD_NO;
            }
        }
      else
        {
          if (gsad_http_attach_sid (response, sid) == MHD_NO)
            {
              MHD_destroy_response (response);
              g_warning ("%s: failed to attach SID, dropping request",
                         __func__);
              return MHD_NO;
            }
        }
    }
  return MHD_YES;
}

/**
 * @brief Guess a content type from a file extension
 *
 * @param[in]  path  filename with extension
 *
 * @return a content_type_t for the file
 */
content_type_t
gsad_http_guess_content_type (const gchar *path)
{
  /* Guess content type. */
  if (g_str_has_suffix (path, ".png"))
    return GSAD_CONTENT_TYPE_IMAGE_PNG;
  else if (g_str_has_suffix (path, ".svg"))
    return GSAD_CONTENT_TYPE_IMAGE_SVG;
  else if (g_str_has_suffix (path, ".html"))
    return GSAD_CONTENT_TYPE_TEXT_HTML;
  else if (g_str_has_suffix (path, ".css"))
    return GSAD_CONTENT_TYPE_TEXT_CSS;
  else if (g_str_has_suffix (path, ".js"))
    return GSAD_CONTENT_TYPE_TEXT_JS;
  else if (g_str_has_suffix (path, ".gif"))
    return GSAD_CONTENT_TYPE_IMAGE_GIF;
  else if (g_str_has_suffix (path, ".json"))
    return GSAD_CONTENT_TYPE_APP_JSON;
  else if (g_str_has_suffix (path, ".txt"))
    return GSAD_CONTENT_TYPE_TEXT_PLAIN;
  else
    return GSAD_CONTENT_TYPE_OCTET_STREAM;
}

/**
 * @brief Adds content-type header fields to a response.
 *
 * This function should be called only once per response and is the only
 * function where values of enum content_types are translated into strings.
 *
 * @param[in,out]  response  Response to add header to.
 * @param[in]      ct        Content Type to set.
 */
void
gsad_http_add_content_type_header (gsad_http_response_t *response,
                                   content_type_t *ct)
{
  if (!response)
    return;

  switch (*ct)
    {
    case GSAD_CONTENT_TYPE_APP_DEB:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "application/deb");
      break;
    case GSAD_CONTENT_TYPE_APP_EXE:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "application/exe");
      break;
    case GSAD_CONTENT_TYPE_APP_XHTML:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "application/xhtml+xml");
      break;
    case GSAD_CONTENT_TYPE_APP_KEY:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "application/key");
      break;
    case GSAD_CONTENT_TYPE_APP_NBE:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "application/nbe");
      break;
    case GSAD_CONTENT_TYPE_APP_PDF:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "application/pdf");
      break;
    case GSAD_CONTENT_TYPE_APP_RPM:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "application/rpm");
      break;
    case GSAD_CONTENT_TYPE_APP_XML:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "application/xml; charset=utf-8");
      break;
    case GSAD_CONTENT_TYPE_IMAGE_PNG:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "image/png");
      break;
    case GSAD_CONTENT_TYPE_IMAGE_SVG:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "image/svg+xml");
      break;
    case GSAD_CONTENT_TYPE_IMAGE_GIF:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "image/gif");
      break;
    case GSAD_CONTENT_TYPE_OCTET_STREAM:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "application/octet-stream");
      break;
    case GSAD_CONTENT_TYPE_TEXT_CSS:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "text/css");
      break;
    case GSAD_CONTENT_TYPE_TEXT_HTML:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "text/html; charset=utf-8");
      break;
    case GSAD_CONTENT_TYPE_TEXT_JS:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "text/javascript");
      break;
    case GSAD_CONTENT_TYPE_TEXT_PLAIN:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "text/plain; charset=utf-8");
      break;
    case GSAD_CONTENT_TYPE_APP_JSON:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "application/json; charset=utf-8");
      break;
    case GSAD_CONTENT_TYPE_DONE:
      break;
    default:
      MHD_add_response_header (response, MHD_HTTP_HEADER_CONTENT_TYPE,
                               "text/plain; charset=utf-8");
      break;
    }
}

/**
 * @brief Sends a HTTP redirection to an uri.
 *
 * @param[in]  connection  The connection handle.
 * @param[in]  uri         The full URI to redirect to.
 * @param[in]  sid         Session ID to add, or NULL.
 *
 * @return MHD_NO in case of a problem. Else MHD_YES.
 */
gsad_http_result_t
gsad_http_send_redirect_to_uri (gsad_http_connection_t *connection,
                                const char *uri, const gchar *sid)
{
  int ret;
  gsad_http_response_t *response;
  char *body;

  /* Some libmicrohttp versions get into an endless loop in https mode
     if an empty body is passed.  As a workaround and because it is
     anyway suggested by the HTTP specs, we provide a short body.  We
     assume that uri does not need to be quoted.  */
  body = g_strdup_printf ("<html><body>Code 303 - Redirecting to"
                          " <a href=\"%s\">%s<a/></body></html>\n",
                          uri, uri);
  response = MHD_create_response_from_buffer (strlen (body), body,
                                              MHD_RESPMEM_MUST_FREE);

  if (!response)
    {
      g_warning ("%s: failed to create response, dropping request", __func__);
      return MHD_NO;
    }
  ret = MHD_add_response_header (response, MHD_HTTP_HEADER_LOCATION, uri);
  if (!ret)
    {
      MHD_destroy_response (response);
      g_warning ("%s: failed to add location header, dropping request",
                 __func__);
      return MHD_NO;
    }

  if (gsad_http_attach_remove_sid (response, sid) == MHD_NO)
    {
      MHD_destroy_response (response);
      g_warning ("%s: failed to attach SID, dropping request", __func__);
      return MHD_NO;
    }

  gsad_http_add_forbid_caching_headers (response);
  gsad_http_add_security_headers (response);
  gsad_http_add_cors_headers (response);
  ret = MHD_queue_response (connection, MHD_HTTP_SEE_OTHER, response);
  MHD_destroy_response (response);
  return ret;
}

/**
 * @brief Send response with given content.
 *
 * @param[in]  connection          Connection handle, e.g. used to send
 * response.
 * @param[in]  content             Content to send in response.
 * @param[in]  status_code         HTTP status code to send.
 * @param[in]  sid                 Session ID to attach, "0" to remove session,
 * or NULL for no session header.
 * @param[in]  content_type        Content type of content.
 * @param[in]  content_disposition Content disposition to add, or NULL for none.
 * @param[in]  content_length      Length of content, or 0 to calculate from
 * content string.
 *
 * @return MHD_YES on success, else MHD_NO.
 */
gsad_http_result_t
gsad_http_send_response_for_content (gsad_http_connection_t *connection,
                                     const gchar *content, int status_code,
                                     const gchar *sid,
                                     content_type_t content_type,
                                     const gchar *content_disposition,
                                     size_t content_length)
{
  gsad_http_response_t *response;
  size_t size;
  int ret;

  if (content)
    size = (content_length ? content_length : strlen (content));
  else
    {
      g_warning ("%s: content is NULL", __func__);
      status_code = MHD_HTTP_INTERNAL_SERVER_ERROR;
      size = 0;
    }
  response = MHD_create_response_from_buffer (
    size, (void *) (content ? content : ""), MHD_RESPMEM_MUST_COPY);

  gsad_http_add_content_type_header (response, &content_type);

  if (content_disposition)
    MHD_add_response_header (response, "Content-Disposition",
                             content_disposition);

  if (gsad_http_attach_remove_sid (response, sid) == MHD_NO)
    {
      return MHD_NO;
    }

  gsad_http_add_forbid_caching_headers (response);
  gsad_http_add_security_headers (response);
  gsad_http_add_cors_headers (response);
  ret = MHD_queue_response (connection, status_code, response);
  MHD_destroy_response (response);
  return ret;
}

/**
 * @brief Attach or remove an HttpOnly authentication cookie.
 */
static gsad_http_result_t
attach_token_cookie (gsad_http_response_t *response, const gchar *name,
                     const gchar *token, time_t expiration)
{
  gsad_settings_t *settings = gsad_settings_get_global_settings ();
  gint64 max_age = MAX ((gint64) expiration - (gint64) time (NULL), 0);
  gchar *value;
  int ret;

  if (token == NULL)
    return MHD_YES;
  if (strspn (
        token,
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.")
      != strlen (token))
    return MHD_NO;

  value = g_strdup_printf (
    "%s=%s; Max-Age=%" G_GINT64_FORMAT "; Path=/; HttpOnly; SameSite=Strict%s",
    name, token, *token ? max_age : 0,
    gsad_settings_enable_secure_cookie (settings) ? "; Secure" : "");
  ret = MHD_add_response_header (response, "Set-Cookie", value);
  g_free (value);
  return ret;
}

/**
 * @brief Send response
 *
 * The passed response data will be freed and can't be used afterwards
 *
 * @param[in]  connection     Connection handle, e.g. used to send response.
 * @param[in]  response       Response.
 * @param[in]  response_data  Response data struct. Response data will be freed.
 * @param[in]  sid            Session ID, or NULL. "0" to remove session.
 *
 * @return MHD_YES on success, else MHD_NO.
 */
gsad_http_result_t
gsad_http_send_response (gsad_http_connection_t *connection,
                         gsad_http_response_t *response,
                         gsad_command_response_data_t *response_data,
                         const gchar *sid)
{
  int ret;
  const gchar *content_disposition;
  content_type_t content_type;
  int status_code;

  if (gsad_http_attach_remove_sid (response, sid) == MHD_NO)
    {
      gsad_command_response_data_free (response_data);
      MHD_destroy_response (response);
      return MHD_NO;
    }

  if (attach_token_cookie (
        response, ACCESS_TOKEN_COOKIE_NAME,
        gsad_command_response_data_get_access_token (response_data),
        gsad_command_response_data_get_token_expiration (response_data))
        == MHD_NO
      || attach_token_cookie (
           response, REFRESH_TOKEN_COOKIE_NAME,
           gsad_command_response_data_get_refresh_token (response_data),
           gsad_command_response_data_get_token_expiration (response_data))
           == MHD_NO)
    {
      gsad_command_response_data_free (response_data);
      MHD_destroy_response (response);
      return MHD_NO;
    }

  content_type = gsad_command_response_data_get_content_type (response_data);

  if (content_type == GSAD_CONTENT_TYPE_STRING)
    {
      MHD_add_response_header (
        response, MHD_HTTP_HEADER_CONTENT_TYPE,
        gsad_command_response_data_get_content_type_string (response_data));
    }
  else
    {
      gsad_http_add_content_type_header (response, &content_type);
    }

  content_disposition =
    gsad_command_response_data_get_content_disposition (response_data);

  if (content_disposition != NULL)
    {
      MHD_add_response_header (response, "Content-Disposition",
                               content_disposition);
    }

  if (gsad_command_response_data_is_allow_caching (response_data) == FALSE)
    gsad_http_add_forbid_caching_headers (response);
  gsad_http_add_security_headers (response);
  gsad_http_add_cors_headers (response);

  status_code = gsad_command_response_data_get_status_code (response_data);

  gsad_command_response_data_free (response_data);

  ret = MHD_queue_response (connection, status_code, response);
  if (ret == MHD_NO)
    {
      /* Assume this was due to a bad request, to keep the MHD "Internal
       * application error" out of the log. */
      gsad_http_send_response_for_content (
        connection, BAD_REQUEST_PAGE, MHD_HTTP_NOT_ACCEPTABLE, NULL,
        GSAD_CONTENT_TYPE_TEXT_HTML, NULL, 0);
      MHD_destroy_response (response);
      return MHD_YES;
    }
  MHD_destroy_response (response);
  return ret;
}

/**
 * @brief Create and send a response
 *
 * The passed response data will be freed and can't be used afterwards
 *
 * @param[in]  connection     Connection handle, e.g. used to send response.
 * @param[in]  data           Data to send in response
 * @param[in]  response_data  Response data struct. Response data will be freed.
 * @param[in]  sid            Session ID, or NULL. "0" to remove session.
 *
 * @return MHD_YES on success, else MHD_NO.
 */
gsad_http_result_t
gsad_http_create_response (gsad_http_connection_t *connection, gchar *data,
                           gsad_command_response_data_t *response_data,
                           const gchar *sid)
{
  gsad_http_response_t *response;
  gsize len = 0;

  len = gsad_command_response_data_get_content_length (response_data);
  if (len == 0 && data)
    {
      len = strlen (data);
    }

  response = MHD_create_response_from_buffer (len, data, MHD_RESPMEM_MUST_FREE);
  return gsad_http_send_response (connection, response, response_data, sid);
}

/**
 * @brief Create a default 404 (not found) http response
 *
 * @param[out]  response_data       Response data to return
 *
 * @return A http response
 */
gsad_http_response_t *
gsad_http_create_not_found_response (
  gsad_command_response_data_t *response_data)
{
  gsad_http_response_t *response;
  int len;

  gsad_command_response_data_set_status_code (response_data,
                                              MHD_HTTP_NOT_FOUND);

  gchar *msg =
    "<!DOCTYPE html>"
    "<html>"
    "<head>"
    "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=UTF-8\" />"
    "<link rel=\"icon\" href=\"/img/favicon.gif\" type=\"image/gif\"></link>"
    "<title>Greenbone Security Assistant</title>"
    "</head>"
    "<body>"
    "<h1>URL not found</h1>"
    "<p>"
    "The requested URL is not available"
    "</p>"
    "</body>"
    "</html>";

  gsad_command_response_data_set_content_type (response_data,
                                               GSAD_CONTENT_TYPE_TEXT_HTML);

  gsad_command_response_data_set_content_length (response_data, strlen (msg));

  len = gsad_command_response_data_get_content_length (response_data);
  response = MHD_create_response_from_buffer (len, msg, MHD_RESPMEM_MUST_COPY);
  return response;
}

/**
 * @brief Allow for reauthentication of a user
 *
 * @param[in]  connection        Connection handle, e.g. used to send response.
 * @param[in]  http_status_code  HTTP status code for the response.
 * @param[in]  reason            Reason for re-authentication
 *
 * @return MHD_YES on success. MHD_NO on errors.
 */
gsad_http_result_t
gsad_http_send_reauthentication (gsad_http_connection_t *connection,
                                 int http_status_code,
                                 gsad_authentication_reason_t reason)
{
  const char *msg;

  switch (reason)
    {
    case LOGIN_FAILED:
      msg = "Login failed.";
      break;
    case LOGIN_ERROR:
      msg = "Login failed. Error during authentication.";
      break;
    case GMP_SERVICE_DOWN:
      msg = "Login failed. GMP Service is down.";
      break;
    case SESSION_EXPIRED:
      msg = "Session expired. Please login again.";
      break;
    case LOGOUT_ALREADY:
      msg = "Already logged out.";
      break;
    case BAD_MISSING_TOKEN:
      msg = "Token missing or bad. Please login again.";
      break;
    case BAD_MISSING_COOKIE:
      msg = "Cookie missing or bad. Please login again.";
      break;
    case LOGOUT:
      msg = "Successfully logged out.";
      break;
    case TOO_MANY_USER_SESSIONS:
      msg = "Login failed. Too many concurrent logins for user.";
      break;
    case UNKNOWN_ERROR:
      msg = "Unknown error.";
      break;
    default:
      msg = "";
    }

  gsad_command_response_data_t *response_data =
    gsad_command_response_data_new ();
  gsad_command_response_data_set_status_code (response_data, http_status_code);

  gchar *xml = gsad_http_create_gsad_message (NULL, msg, response_data);

  return gsad_http_create_response (connection, xml, response_data, REMOVE_SID);
}

/**
 * @brief Reads from a file.
 *
 * @param[in]  cls  File.
 * @param[in]  pos  Position in file to start reading.
 * @param[out] buf  Buffer to read into.
 * @param[in]  max  Maximum number of bytes to read.
 *
 * @return The number of bytes read.
 */
static int
file_reader (void *cls, uint64_t pos, char *buf, int max)
{
  FILE *file = cls;

  fseek (file, pos, SEEK_SET);
  return fread (buf, 1, max, file);
}

/**
 * @brief Create a response to serve a file from a path.
 *
 * @param[in]   connection           Connection.
 * @param[in]   url                  Requested URL.
 * @param[in]   path                 Path to file.
 * @param[out]  response_data        Return response data
 *
 * @return Response to send in combination with the response code. NULL only
 *         if file information could not be retrieved.
 */
gsad_http_response_t *
gsad_http_create_file_content_response (
  gsad_http_connection_t *connection, const char *url, const char *path,
  gsad_command_response_data_t *response_data)
{
  char date_2822[DATE_2822_LEN];
  struct tm mtime;
  time_t next_week;
  gsad_http_response_t *response;
  FILE *file;
  struct stat buf;

  gsad_command_response_data_set_status_code (response_data, MHD_HTTP_OK);

  if (!str_equal (path, "index.html") && !gvm_file_exists (path))
    {
      /* path does not exists or is not a file */
      /* return index.html to show page not found via js */
      g_debug ("File %s not found. Return index.html", path);

      path = "index.html";
      gsad_command_response_data_set_status_code (response_data,
                                                  MHD_HTTP_NOT_FOUND);
    }

  file = fopen (path, "r"); /* this file is just read and sent */

  if (file == NULL)
    {
      g_debug ("File %s failed, ", path);
      return gsad_http_create_not_found_response (response_data);
    }

  /* Guess content type. */
  gsad_command_response_data_set_content_type (
    response_data, gsad_http_guess_content_type (path));

  if (stat (path, &buf))
    {
      /* File information could not be retrieved. */
      g_critical ("%s: file <%s> can not be stat'ed.\n", __func__, path);
      fclose (file);
      return gsad_http_create_not_found_response (response_data);
    }

  /* Make sure the requested path really is a file. */
  if ((buf.st_mode & S_IFMT) != S_IFREG)
    {
      fclose (file);
      g_debug ("Path %s is not a file.", path);
      return gsad_http_create_not_found_response (response_data);
    }

  response = MHD_create_response_from_callback (
    buf.st_size, 32 * 1024, (MHD_ContentReaderCallback) &file_reader, file,
    (MHD_ContentReaderFreeCallback) &fclose);

  if (localtime_r (&buf.st_mtime, &mtime)
      && strftime (date_2822, DATE_2822_LEN, "%a, %d %b %Y %H:%M:%S %Z",
                   &mtime))
    {
      MHD_add_response_header (response, "Last-Modified", date_2822);
    }

  next_week = time (NULL) + 7 * 24 * 60 * 60;
  if (localtime_r (&next_week, &mtime)
      && strftime (date_2822, DATE_2822_LEN, "%a, %d %b %Y %H:%M:%S %Z",
                   &mtime))
    {
      MHD_add_response_header (response, "Expires", date_2822);
    }

  return response;
}

/**
 * @brief Append a request param to a string.
 *
 * @param[in]  string  String.
 * @param[in]  kind    Kind of request data.
 * @param[in]  key     Key.
 * @param[in]  value   Value.
 *
 * @return MHD_YES.
 */
gsad_http_result_t
append_param (void *string, enum MHD_ValueKind kind, const char *key,
              const char *value)
{
  if (value == NULL)
    /* http://foo/bar?key */
    return MHD_YES;
  if (key == NULL)
    {
      assert (0);
      return MHD_YES;
    }
  /* http://foo/bar?key=value */
  if (strcmp (key, "token") && strcmp (key, "r"))
    {
      g_string_append ((GString *) string, key);
      g_string_append ((GString *) string, "=");
      g_string_append ((GString *) string, value);
      g_string_append ((GString *) string, "&");
    }
  return MHD_YES;
}

/**
 * @brief Add security headers to a MHD response.
 */
void
gsad_http_add_security_headers (gsad_http_response_t *response)
{
  gsad_settings_t *gsad_global_settings = gsad_settings_get_global_settings ();
  const gchar *http_x_frame_options =
    gsad_settings_get_http_x_frame_options (gsad_global_settings);
  const gchar *http_content_security_policy =
    gsad_settings_get_http_content_security_policy (gsad_global_settings);
  const gchar *http_cross_origin_embedder_policy =
    gsad_settings_get_http_coep (gsad_global_settings);
  const gchar *http_cross_origin_opener_policy =
    gsad_settings_get_http_coop (gsad_global_settings);
  const gchar *http_cross_origin_resource_policy =
    gsad_settings_get_http_corp (gsad_global_settings);
  const gchar *http_strict_transport_security =
    gsad_settings_get_http_strict_transport_security (gsad_global_settings);

  if (http_x_frame_options && strlen (http_x_frame_options) > 0)
    MHD_add_response_header (response, "X-Frame-Options", http_x_frame_options);

  if (http_cross_origin_embedder_policy
      && strlen (http_cross_origin_embedder_policy) > 0)
    MHD_add_response_header (response, "Cross-Origin-Embedder-Policy",
                             http_cross_origin_embedder_policy);

  if (http_cross_origin_resource_policy
      && strlen (http_cross_origin_resource_policy) > 0)
    MHD_add_response_header (response, "Cross-Origin-Opener-Policy",
                             http_cross_origin_resource_policy);

  if (http_cross_origin_opener_policy
      && strlen (http_cross_origin_opener_policy) > 0)
    MHD_add_response_header (response, "Cross-Origin-Resource-Policy",
                             http_cross_origin_opener_policy);

  if (http_content_security_policy && strlen (http_content_security_policy) > 0)
    MHD_add_response_header (response, "Content-Security-Policy",
                             http_content_security_policy);

  if (http_strict_transport_security
      && strlen (http_strict_transport_security) > 0)
    MHD_add_response_header (response, "Strict-Transport-Security",
                             http_strict_transport_security);
}

/**
 * @brief Add guest chart content security headers to a MHD response.
 */
void
gsad_http_add_guest_chart_content_security_headers (
  gsad_http_response_t *response)
{
  gsad_settings_t *gsad_global_settings = gsad_settings_get_global_settings ();
  const char *http_guest_chart_x_frame_options =
    gsad_settings_get_http_guest_chart_x_frame_options (gsad_global_settings);
  if (http_guest_chart_x_frame_options
      && strlen (http_guest_chart_x_frame_options) > 0)
    MHD_add_response_header (response, "X-Frame-Options",
                             http_guest_chart_x_frame_options);

  const char *http_guest_chart_content_security_policy =
    gsad_settings_get_http_guest_chart_content_security_policy (
      gsad_global_settings);
  if (http_guest_chart_content_security_policy
      && strlen (http_guest_chart_content_security_policy) > 0)
    MHD_add_response_header (response, "Content-Security-Policy",
                             http_guest_chart_content_security_policy);
}

void
gsad_http_add_cors_headers (gsad_http_response_t *response)
{
  gsad_settings_t *gsad_global_settings = gsad_settings_get_global_settings ();
  const gchar *http_cors_origin =
    gsad_settings_get_http_cors_origin (gsad_global_settings);
  if (http_cors_origin && strlen (http_cors_origin) > 0)
    {
      MHD_add_response_header (response, "Access-Control-Allow-Origin",
                               http_cors_origin);
      MHD_add_response_header (response, "Access-Control-Allow-Credentials",
                               "true");
      MHD_add_response_header (response, "Access-Control-Allow-Methods",
                               "GET, POST, OPTIONS");
      MHD_add_response_header (response, "Access-Control-Allow-Headers",
                               "Authorization");
    }
}

/**
 * @brief Add header to forbid caching to a HTTP response.
 *
 * @param[in]  response       The HTTP response to add the headers to.
 */
void
gsad_http_add_forbid_caching_headers (gsad_http_response_t *response)
{
  MHD_add_response_header (response, MHD_HTTP_HEADER_EXPIRES, "-1");
  MHD_add_response_header (response, MHD_HTTP_HEADER_CACHE_CONTROL,
                           "no-cache, no-store");
  MHD_add_response_header (response, MHD_HTTP_HEADER_PRAGMA, "no-cache");
}

/**
 * @brief Get the client's address.
 *
 * @param[in]   conn             Connection.
 * @param[out]  client_address   Buffer to store client address. Must have at
 *                               least INET6_ADDRSTRLEN bytes.
 *
 * @return  0 success, 1 invalid UTF-8 in X-Real-IP header
 */
int
gsad_http_get_client_address (gsad_http_connection_t *conn,
                              gchar *client_address)
{
  const char *x_real_ip;
  gsad_settings_t *gsad_global_settings = gsad_settings_get_global_settings ();

  /* First try X-Real-IP header (unless told to ignore), then MHD connection. */

  x_real_ip = MHD_lookup_connection_value (conn, MHD_HEADER_KIND, "X-Real-IP");

  if (gsad_settings_is_http_x_real_ip_enabled (gsad_global_settings)
      && x_real_ip && g_utf8_validate (x_real_ip, -1, NULL) == FALSE)
    return 1;
  else if (gsad_settings_is_http_x_real_ip_enabled (gsad_global_settings)
           && x_real_ip != NULL)
    strncpy (client_address, x_real_ip, INET6_ADDRSTRLEN);
  else if (gsad_settings_is_http_unix_socket_enabled (gsad_global_settings))
    strncpy (client_address, "unix_socket", INET6_ADDRSTRLEN);
  else
    {
      const union MHD_ConnectionInfo *info;

      info = MHD_get_connection_info (conn, MHD_CONNECTION_INFO_CLIENT_ADDRESS);
      sockaddr_as_str ((struct sockaddr_storage *) info->client_addr,
                       client_address);
    }
  return 0;
}

/**
 * @brief Serves part of a POST request.
 *
 * Implements an MHD_PostDataIterator.
 *
 * Called one or more times to collect the multiple parts (key/value pairs)
 * of a POST request.  Fills the params of a gsad_connection_info.
 *
 * After serve_post, the connection info is free'd.
 *
 * @param[in,out]  coninfo_cls   Connection info (a gsad_connection_info).
 * @param[in]      kind          Type of request data (header, cookie, etc.).
 * @param[in]      key           Name of data (name of request variable).
 * @param[in]      filename      Name of uploaded file if any, else NULL.
 * @param[in]      content_type  MIME type of data if known, else NULL.
 * @param[in]      transfer_encoding  Transfer encoding if known, else NULL.
 * @param[in]      data          Data.
 * @param[in]      off           Offset into entire data.
 * @param[in]      size          Size of data, in bytes.
 *
 * @return MHD_YES to continue iterating over post data, MHD_NO to stop.
 */
gsad_http_result_t
serve_post (void *coninfo_cls, enum MHD_ValueKind kind, const char *key,
            const char *filename, const char *content_type,
            const char *transfer_encoding, const char *data, uint64_t off,
            size_t size)
{
  gsad_connection_info_t *con_info = (gsad_connection_info_t *) coninfo_cls;

  if (NULL != key)
    {
      params_mhd_append (gsad_connection_info_get_params (con_info), key,
                         filename, data, size, off);
      return MHD_YES;
    }
  return MHD_NO;
}

/**
 * @brief Wrap some XML in an envelope.
 *
 * @param[in]     credentials    Credentials to get user information from.
 * @param[in]     xml            XML string. Freed before exit.
 * @param[in,out] response_data  Extra data return for the HTTP response.
 *
 * @return Enveloped GMP XML.
 */
char *
gsad_http_create_envelope (gsad_credentials_t *credentials, gchar *xml,
                           gsad_command_response_data_t *response_data)
{
  assert (credentials);

  const gchar *jwt = gsad_credentials_get_jwt (credentials);
  gsad_user_t *user = gsad_credentials_get_user (credentials);

  GString *string = g_string_new ("<envelope>");

  if (user)
    {
      const gchar *timezone = gsad_user_get_timezone (user);
      const gchar *locale = gsad_user_get_language (user);
      const gchar *client_address = gsad_user_get_client_address (user);
      const gchar *token = gsad_user_get_token (user);
      xml_string_append (string,
                         "<client_address>%s</client_address>"
                         "<i18n>%s</i18n>"
                         "<timezone>%s</timezone>"
                         "<token>%s</token>",
                         client_address ? client_address : "",
                         locale ? locale : "", timezone ? timezone : "",
                         token ? token : "");
    }

  if (jwt)
    {
      xml_string_append (string, "<jwt>%s</jwt>", jwt);
    }

  xml_string_append (string, "<version>%s</version>", GSAD_VERSION);

  g_string_append (string, xml);
  g_string_append (string, "</envelope>");
  g_free (xml);

  gchar *envelope = g_string_free (string, FALSE);

  gsad_command_response_data_set_content_length (response_data,
                                                 strlen (envelope));
  gsad_command_response_data_set_content_type (response_data,
                                               GSAD_CONTENT_TYPE_APP_XML);

  return envelope;
}

/**
 * @brief Create a <gsad_message> response XML
 *
 * @param[in]  credentials     User authentication information, if available.
 * @param[in]  message         The response message.
 * @param[out] response_data   Extra data return for the HTTP response.
 *
 * @return An XML document as a newly allocated string.
 */
gchar *
gsad_http_create_gsad_message (gsad_credentials_t *credentials,
                               const char *message,
                               gsad_command_response_data_t *response_data)
{
  gchar *gsad_response = g_markup_printf_escaped ("<gsad_response>"
                                                  "<message>%s</message>"
                                                  "</gsad_response>",
                                                  message ? message : "");

  if (credentials)
    {
      return gsad_http_create_envelope (credentials, gsad_response,
                                        response_data);
    }

  gchar *envelope = g_strdup_printf ("<envelope>"
                                     "<version>%s</version>"
                                     "<token></token>"
                                     "%s"
                                     "</envelope>",
                                     GSAD_VERSION, gsad_response);
  g_free (gsad_response);

  gsad_command_response_data_set_content_length (response_data,
                                                 strlen (envelope));
  gsad_command_response_data_set_content_type (response_data,
                                               GSAD_CONTENT_TYPE_APP_XML);

  return envelope;
}
