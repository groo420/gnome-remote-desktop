/*
 * Copyright (C) 2026 The GNOME Remote Desktop contributors
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA
 * 02111-1307, USA.
 */

#include "config.h"

#include "grd-rdp-kerberos-acceptor.h"

#include <pwd.h>
#include <string.h>
#include <winpr/sspi.h>

#include "grd-session-rdp.h"

typedef enum _AcceptorState
{
  ACCEPTOR_STATE_NEW,
  ACCEPTOR_STATE_CONTINUE,
  ACCEPTOR_STATE_DONE,
} AcceptorState;

/*
 * Accepts the Kerberos authentication of one client on behalf of a handover
 * daemon, which can't read the keytab.
 *
 * It only ever accepts a single client, and only the user the client already
 * authenticated as before it was redirected.
 */
struct _GrdRdpKerberosAcceptor
{
  GObject parent;

  char *keytab;
  char *username;

  GMutex mutex;
  AcceptorState state;

  SecurityFunctionTableA *sspi;
  gboolean has_credentials;
  CredHandle credentials;
  gboolean has_context;
  CtxtHandle context;
};

G_DEFINE_TYPE (GrdRdpKerberosAcceptor, grd_rdp_kerberos_acceptor, G_TYPE_OBJECT)

GrdRdpKerberosAcceptor *
grd_rdp_kerberos_acceptor_new (const char *keytab,
                               const char *username)
{
  GrdRdpKerberosAcceptor *acceptor;

  g_return_val_if_fail (keytab, NULL);
  g_return_val_if_fail (username, NULL);

  acceptor = g_object_new (GRD_TYPE_RDP_KERBEROS_ACCEPTOR, NULL);
  acceptor->keytab = g_strdup (keytab);
  acceptor->username = g_strdup (username);

  return acceptor;
}

const char *
grd_rdp_kerberos_acceptor_get_username (GrdRdpKerberosAcceptor *acceptor)
{
  return acceptor->username;
}

static void
set_security_error (GError          **error,
                    const char       *message,
                    SECURITY_STATUS   status)
{
  g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
               "%s: %s", message, GetSecurityStatusString (status));
}

static gboolean
acquire_credentials (GrdRdpKerberosAcceptor  *acceptor,
                     GError                 **error)
{
  SEC_WINNT_AUTH_IDENTITY_WINPR_V2 identity = {};
  SEC_WINPR_KERBEROS_SETTINGS_V2 *kerberos_settings;
  SECURITY_STATUS status;

  acceptor->sspi = InitSecurityInterfaceExA (SSPI_INTERFACE_WINPR);
  kerberos_settings = sspi_AllocSecKerberosSettings ();
  if (!acceptor->sspi || !kerberos_settings)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   "Failed to initialize the security interface");
      sspi_FreeSecKerberosSettings (kerberos_settings);
      return FALSE;
    }

  /* The settings are freed with free () */
  kerberos_settings->keytab = strdup (acceptor->keytab);

  identity.version = SEC_WINNT_AUTH_IDENTITY_WINPR_V2_REVISION_1;
  identity.identity.Version = SEC_WINNT_AUTH_IDENTITY_VERSION;
  identity.identity.Length = sizeof identity.identity;
  identity.identity.Flags = SEC_WINNT_AUTH_IDENTITY_UNICODE |
                            SEC_WINNT_AUTH_IDENTITY_EXTENDED_v2;
  identity.kerberosSettingsV2 = kerberos_settings;

  status = acceptor->sspi->AcquireCredentialsHandleA (NULL,
                                                      (char *) KERBEROS_SSP_NAME,
                                                      SECPKG_CRED_INBOUND,
                                                      NULL, &identity,
                                                      NULL, NULL,
                                                      &acceptor->credentials,
                                                      NULL);
  sspi_FreeSecKerberosSettings (kerberos_settings);

  if (status != SEC_E_OK)
    {
      set_security_error (error, "Failed to acquire Kerberos credentials",
                          status);
      return FALSE;
    }
  acceptor->has_credentials = TRUE;

  return TRUE;
}

static gboolean
check_client_identity (GrdRdpKerberosAcceptor  *acceptor,
                       GError                 **error)
{
  SecPkgContext_AuthIdentity auth_identity = {};
  g_autofree struct passwd *pwd = NULL;
  SECURITY_STATUS status;

  status = acceptor->sspi->QueryContextAttributesA (&acceptor->context,
                                                    SECPKG_ATTR_AUTH_IDENTITY,
                                                    &auth_identity);
  if (status != SEC_E_OK)
    {
      set_security_error (error, "Failed to query the client identity", status);
      return FALSE;
    }

  pwd = grd_session_rdp_get_passwd_entry_for_principal (auth_identity.User,
                                                        auth_identity.Domain,
                                                        NULL, error);
  if (!pwd)
    return FALSE;

  if (pwd->pw_uid == 0 || g_strcmp0 (pwd->pw_name, acceptor->username) != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                   "The redirected client authenticated as a different user");
      return FALSE;
    }

  return TRUE;
}

static gboolean
export_security_context (GrdRdpKerberosAcceptor  *acceptor,
                         GVariant               **security_context,
                         GError                 **error)
{
  SecBuffer buffer = {};
  SECURITY_STATUS status;

  status = acceptor->sspi->ExportSecurityContext (&acceptor->context, 0,
                                                  &buffer, NULL);
  if (status != SEC_E_OK)
    {
      set_security_error (error, "Failed to export the security context",
                          status);
      return FALSE;
    }

  *security_context = g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                                 buffer.pvBuffer,
                                                 buffer.cbBuffer, 1);

  explicit_bzero (buffer.pvBuffer, buffer.cbBuffer);
  acceptor->sspi->FreeContextBuffer (buffer.pvBuffer);

  return TRUE;
}

static gboolean
process_token (GrdRdpKerberosAcceptor  *acceptor,
               GVariant                *token,
               GVariant               **reply,
               gboolean                *complete,
               GVariant               **security_context,
               GError                 **error)
{
  const ULONG request_flags = ASC_REQ_MUTUAL_AUTH | ASC_REQ_CONFIDENTIALITY |
                              ASC_REQ_CONNECTION | ASC_REQ_USE_SESSION_KEY |
                              ASC_REQ_SEQUENCE_DETECT | ASC_REQ_EXTENDED_ERROR;
  g_autofree uint8_t *input_data = NULL;
  g_autofree uint8_t *output_data = NULL;
  SecBuffer input_buffer = {};
  SecBuffer output_buffer = {};
  SecBufferDesc input = { SECBUFFER_VERSION, 1, &input_buffer };
  SecBufferDesc output = { SECBUFFER_VERSION, 1, &output_buffer };
  g_autoptr (GVariant) new_security_context = NULL;
  SecPkgInfoA *package_info = NULL;
  CtxtHandle new_context;
  const uint8_t *token_data;
  size_t token_size = 0;
  uint32_t max_token_size;
  ULONG context_attributes = 0;
  SECURITY_STATUS status;

  if (!acceptor->has_credentials && !acquire_credentials (acceptor, error))
    return FALSE;

  status = acceptor->sspi->QuerySecurityPackageInfoA ((char *) KERBEROS_SSP_NAME,
                                                      &package_info);
  if (status != SEC_E_OK)
    {
      set_security_error (error, "Failed to query the Kerberos package", status);
      return FALSE;
    }
  max_token_size = package_info->cbMaxToken;
  acceptor->sspi->FreeContextBuffer (package_info);

  token_data = g_variant_get_fixed_array (token, &token_size, 1);
  if (token_size == 0 || token_size > max_token_size)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                   "Kerberos token has an invalid size");
      return FALSE;
    }

  input_data = g_memdup2 (token_data, token_size);
  input_buffer.BufferType = SECBUFFER_TOKEN;
  input_buffer.pvBuffer = input_data;
  input_buffer.cbBuffer = token_size;

  output_data = g_malloc0 (max_token_size);
  output_buffer.BufferType = SECBUFFER_TOKEN;
  output_buffer.pvBuffer = output_data;
  output_buffer.cbBuffer = max_token_size;

  SecInvalidateHandle (&new_context);
  status = acceptor->sspi->AcceptSecurityContext (
             &acceptor->credentials,
             acceptor->has_context ? &acceptor->context : NULL,
             &input, request_flags, SECURITY_NATIVE_DREP,
             acceptor->has_context ? &acceptor->context : &new_context,
             &output, &context_attributes, NULL);
  if (status != SEC_E_OK && status != SEC_I_CONTINUE_NEEDED)
    {
      set_security_error (error, "Failed to accept the Kerberos token", status);
      return FALSE;
    }

  if (!acceptor->has_context)
    {
      acceptor->context = new_context;
      acceptor->has_context = TRUE;
    }

  if (status == SEC_E_OK)
    {
      if (!check_client_identity (acceptor, error))
        return FALSE;

      if (!export_security_context (acceptor, &new_security_context, error))
        return FALSE;
    }
  else
    {
      new_security_context = g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                                        NULL, 0, 1);
    }

  *reply = g_variant_ref_sink (
             g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE,
                                        output_buffer.pvBuffer,
                                        output_buffer.cbBuffer, 1));
  *complete = status == SEC_E_OK;
  *security_context = g_variant_ref_sink (g_steal_pointer (&new_security_context));

  return TRUE;
}

/*
 * Processes one token of the client. May block, as it might need to contact
 * the KDC.
 *
 * After the client was accepted, or after a failure, every further token is
 * refused.
 */
gboolean
grd_rdp_kerberos_acceptor_accept (GrdRdpKerberosAcceptor  *acceptor,
                                  GVariant                *token,
                                  GVariant               **reply,
                                  gboolean                *complete,
                                  GVariant               **security_context,
                                  GError                 **error)
{
  gboolean success = FALSE;

  if (!g_mutex_trylock (&acceptor->mutex))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_BUSY,
                   "A Kerberos token is already being processed");
      return FALSE;
    }

  if (acceptor->state == ACCEPTOR_STATE_DONE)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                   "No Kerberos token is expected");
    }
  else
    {
      success = process_token (acceptor, token, reply, complete,
                               security_context, error);
      acceptor->state = success && !*complete ? ACCEPTOR_STATE_CONTINUE
                                              : ACCEPTOR_STATE_DONE;
    }

  g_mutex_unlock (&acceptor->mutex);

  return success;
}

static void
grd_rdp_kerberos_acceptor_finalize (GObject *object)
{
  GrdRdpKerberosAcceptor *acceptor = GRD_RDP_KERBEROS_ACCEPTOR (object);

  if (acceptor->has_context)
    acceptor->sspi->DeleteSecurityContext (&acceptor->context);
  if (acceptor->has_credentials)
    acceptor->sspi->FreeCredentialsHandle (&acceptor->credentials);

  g_clear_pointer (&acceptor->username, g_free);
  g_clear_pointer (&acceptor->keytab, g_free);
  g_mutex_clear (&acceptor->mutex);

  G_OBJECT_CLASS (grd_rdp_kerberos_acceptor_parent_class)->finalize (object);
}

static void
grd_rdp_kerberos_acceptor_init (GrdRdpKerberosAcceptor *acceptor)
{
  g_mutex_init (&acceptor->mutex);
}

static void
grd_rdp_kerberos_acceptor_class_init (GrdRdpKerberosAcceptorClass *klass)
{
  GObjectClass *object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = grd_rdp_kerberos_acceptor_finalize;
}
