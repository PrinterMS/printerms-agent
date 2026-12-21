#!/bin/sh
# ADR-0133
set -eu

DOWNLOAD_BASE="${PRINTERMS_DOWNLOAD_BASE:-https://github.com/PrinterMS/printerms-agent/releases/latest/download}"
SERVER_URL="${DCA_SERVER_URL:-https://api.printerms.com}"
ENROLL_CODE="${DCA_ENROLLMENT_CODE:-}"
INSTALL_TICKET="${DCA_INSTALL_TICKET:-}"
REQUESTED_CIDRS="${DCA_CIDRS:-}"
INSTALL_TOKEN="${DCA_INSTALL_TOKEN:-}"
INSTALL_TOKEN_FILE="${DCA_INSTALL_TOKEN_FILE:-}"
REQUESTED_UPDATE_MODE="${DCA_UPDATE_MODE:-}"
CHECKSUMS_SHA256="${PRINTERMS_CHECKSUMS_SHA256:-}"
SERVICE_NAME="printerms-agent"
SERVICE_USER="printerms-agent"
ACTION="${1:-install}"
case "$ACTION" in
  --uninstall) ACTION=uninstall ;;
esac

log()  { printf '[printerms] %s\n' "$*"; }
die()  { printf '[printerms] ERROR: %s\n' "$*" >&2; exit 1; }

# BEGIN GENERATED INSTALLER MESSAGES
installer_message() {
  _message_key=$1
  shift
  case "${PRINTERMS_LANGUAGE:-hu}:$_message_key" in
    hu:range_example) _message_format='DCA_CIDRS: %s. Példa: DCA_CIDRS=10.20.0.0/24,10.20.1.15 (IPv4-címek vagy /16 és /32 közötti tartományok, vesszővel elválasztva).'; ;;
    hu:range_limit) _message_format='legfeljebb 64 IP-cím vagy tartomány adható meg'; ;;
    hu:range_invalid) _message_format='érvénytelen IPv4-cím vagy tartomány: %s'; ;;
    hu:range_prefix_invalid) _message_format='érvénytelen tartomány: %s'; ;;
    hu:range_prefix_bounds) _message_format='a tartomány /16 és /32 között lehet: %s'; ;;
    hu:range_forbidden) _message_format='0.x.x.x, loopback (127.x.x.x), multicast (224.0.0.0/4) vagy 255.255.255.255 cím nem pásztázható: %s'; ;;
    hu:cleanup_start) _message_format='az aktiválás nem fejeződött be; az ügynök fájljainak törlése...'; ;;
    hu:cleanup_directory) _message_format='figyelem: a data_dir nem különálló könyvtár (%s); biztonsági okból nem töröltük.'; ;;
    hu:cleanup_complete) _message_format='Az aktiválás nem fejeződött be. A telepítés leállt, és az ügynök helyi fájljai törölve lettek.'; ;;
    hu:retry_invitation) _message_format='Az újrapróbálkozáshoz kérjen új telepítési meghívót a PrinterMS felhasználójától.'; ;;
    hu:code_unavailable) _message_format='Az aktiválási kód még nem érhető el. Később így kérdezheti le:'; ;;
    hu:code_background) _message_format='Ezt a terminált bezárhatja: az ügynök tovább vár, és lejáratkor új kódot kér.'; ;;
    hu:uninstall_start) _message_format='az ügynök leállítása és eltávolítása...'; ;;
    hu:revoke_start) _message_format='a gép hozzáférésének visszavonása a szerveren...'; ;;
    hu:state_retained) _message_format='a program és a szolgáltatás eltávolítva. A beállítások és az állapot megmaradt (PRINTERMS_KEEP_STATE=1):'; ;;
    hu:reinstall_identity) _message_format='A telepítő újbóli futtatásával az ügynök ugyanazzal az azonosítóval folytatja.'; ;;
    hu:uninstall_complete) _message_format='Az ügynök teljesen eltávolítva: a szolgáltatás, a program, a beállítások és az állapot törölve erről a gépről.'; ;;
    hu:revoke_complete) _message_format='A gép hozzáférése visszavonva; ezt a PrinterMS-ben a Hálózatok oldalon is ellenőrizheti.'; ;;
    hu:requested_ranges) _message_format='kért IP-címek és tartományok: %s'; ;;
    hu:existing_ranges) _message_format='A DCA_CIDRS nem módosítja a meglévő beállítást. A figyelt IP-címeket a PrinterMS-ben, a hálózat beállításainál módosíthatja.'; ;;
    hu:sha256sum_or_shasum_is_required) _message_format='sha256sum or shasum is required.'; ;;
    hu:please_run_the_verified_command_from_printerms_it_requests) _message_format='please run the verified command from PrinterMS; it requests sudo only after validating this installer.'; ;;
    hu:curl_is_required_e_g_apt_get_install_curl) _message_format='curl is required (e.g. apt-get install curl / dnf install curl).'; ;;
    hu:tar_is_required) _message_format='tar is required.'; ;;
    hu:32_bit_arm_is_not_supported_install_a_64) _message_format='32-bit ARM is not supported. Install a 64-bit OS (arm64) on this device.'; ;;
    hu:unsupported_architecture_s) _message_format='unsupported architecture: %s'; ;;
    hu:no_systemd_found_use_the_docker_image_instead_see) _message_format='no systemd found. Use the Docker image instead (see the Agents page).'; ;;
    hu:unsupported_os_s) _message_format='unsupported OS: %s'; ;;
    hu:the_agent_is_installed_and_waits_for_activation) _message_format='the agent is installed and waits for activation ...'; ;;
    hu:configured_data_dir_is_empty) _message_format='configured data_dir is empty.'; ;;
    hu:configured_data_dir_must_be_an_absolute_path_s) _message_format='configured data_dir must be an absolute path: %s'; ;;
    hu:configured_data_dir_contains_a_line_break) _message_format='configured data_dir contains a line break.'; ;;
    hu:configured_data_dir_is_not_a_dedicated_state_directory) _message_format='configured data_dir is not a dedicated state directory: %s'; ;;
    hu:configured_linux_data_dir_is_incompatible_with_the_hardened) _message_format='configured Linux data_dir is incompatible with the hardened service: %s'; ;;
    hu:configured_data_dir_is_not_suitable_for_a_system) _message_format='configured data_dir is not suitable for a system launch daemon: %s'; ;;
    hu:a_signed_agent_update_is_in_progress_retry_uninstall) _message_format='a signed agent update is in progress; retry uninstall after it completes.'; ;;
    hu:note_data_dir_looks_non_dedicated_s_leaving_it) _message_format='note: data_dir looks non-dedicated (%s); leaving it. Remove it manually if intended.'; ;;
    hu:printerms_download_base_must_be_an_https_url) _message_format='PRINTERMS_DOWNLOAD_BASE must be an HTTPS URL.'; ;;
    hu:dca_server_url_permits_http_only_for_localhost_127) _message_format='DCA_SERVER_URL permits HTTP only for localhost, 127.0.0.1, or [::1].'; ;;
    hu:dca_server_url_must_be_an_absolute_https_url) _message_format='DCA_SERVER_URL must be an absolute HTTPS URL, except for loopback-only local development.'; ;;
    hu:dca_server_url_must_include_a_hostname) _message_format='DCA_SERVER_URL must include a hostname.'; ;;
    hu:dca_server_url_contains_unsupported_url_characters) _message_format='DCA_SERVER_URL contains unsupported URL characters.'; ;;
    hu:printerms_checksums_sha256_is_missing_or_invalid_copy_a) _message_format='PRINTERMS_CHECKSUMS_SHA256 is missing or invalid. Copy a fresh verified install command from PrinterMS.'; ;;
    hu:downloading_s) _message_format='downloading %s ...'; ;;
    hu:download_failed_s) _message_format='download failed: %s'; ;;
    hu:verifying_checksum) _message_format='verifying checksum ...'; ;;
    hu:checksums_txt_sha_256_mismatch_aborting) _message_format='checksums.txt SHA-256 mismatch. Aborting.'; ;;
    hu:checksum_for_s_not_found_in_checksums_txt) _message_format='checksum for %s not found in checksums.txt'; ;;
    hu:checksum_mismatch_expected_s_got_s_aborting) _message_format='checksum mismatch! expected %s got %s. Aborting.'; ;;
    hu:checksum_ok) _message_format='checksum OK.'; ;;
    hu:could_not_download_checksums_txt_refusing_to_install_an) _message_format='could not download checksums.txt; refusing to install an unverified binary.'; ;;
    hu:extract_failed) _message_format='extract failed'; ;;
    hu:binary_not_found_in_archive) _message_format='binary not found in archive'; ;;
    hu:binary_in_archive_is_not_executable) _message_format='binary in archive is not executable'; ;;
    hu:dca_enrollment_code_is_invalid_copy_a_fresh_code) _message_format='DCA_ENROLLMENT_CODE is invalid; copy a fresh code from the Agents page.'; ;;
    hu:existing_config_is_invalid_the_running_installation_was_left) _message_format='existing config is invalid; the running installation was left untouched.'; ;;
    hu:a_signed_agent_update_is_in_progress_retry_this) _message_format='a signed agent update is in progress; retry this installer after it completes.'; ;;
    hu:existing_s_account_has_an_unexpected_primary_group) _message_format='existing %s account has an unexpected primary group.'; ;;
    hu:existing_s_account_is_login_capable_refusing_to_reuse) _message_format='existing %s account is login-capable; refusing to reuse it.'; ;;
    hu:writing_s) _message_format='writing %s ...'; ;;
    hu:refreshing_the_unfinished_installation_with_the_new_invitation_ticket) _message_format='refreshing the unfinished installation with the new invitation ticket ...'; ;;
    hu:existing_config_kept_upgrade_edit_s_to_change_settings) _message_format='existing config kept (upgrade). Edit %s to change settings.'; ;;
    hu:waiting_for_approval_from_a_trusted_printerms_session) _message_format='waiting for approval from a trusted PrinterMS session ...'; ;;
    hu:agent_activation_failed) _message_format='agent activation failed'; ;;
    hu:installing_systemd_service) _message_format='installing systemd service ...'; ;;
    hu:done_status_systemctl_status_s) _message_format='done. Status:  systemctl status %s'; ;;
    hu:installing_launchd_daemon) _message_format='installing launchd daemon ...'; ;;
    hu:done_the_agent_is_running_as_com_printerms_agent) _message_format='done. The agent is running as com.printerms.agent.'; ;;
    hu:dca_install_token_is_invalid) _message_format='a DCA_INSTALL_TOKEN érvénytelen: 26 karakter lehet (A-Z, 2-7). Másolja ki újra a parancsot a telepítő oldalról.'; ;;
    hu:using_the_install_link) _message_format='telepítő link érzékelve: az ügynök aktiválási kód nélkül csatlakozik'; ;;
    hu:the_agent_is_installed_and_connects_with_the_install_link) _message_format='az ügynök települt, és a telepítő linkkel csatlakozik ...'; ;;
    hu:macos_13_or_newer_is_required_s) _message_format='Ez a macOS (%s) túl régi, a PrinterMS ügynök nem támogatja. macOS 13 Ventura vagy újabb rendszer kell. Frissítse a gépet, vagy telepítse az ügynököt egy másik gépre ugyanazon a hálózaton (Windows 10/11, Linux, Raspberry Pi vagy Docker). Semmi nem változott.'; ;;
    hu:install_failed_code) _message_format='A telepítés nem sikerült. Hibakód: %s. Kérjük, mondja meg ezt a kódot a szolgáltatójának.'; ;;
    hu:install_link_not_connected_code) _message_format='Az ügynök települt, de a telepítő linkkel még nem csatlakozott. Hibakód: %s. Kérjük, mondja meg ezt a kódot a szolgáltatójának.'; ;;
    hu:update_mode_invalid) _message_format='DCA_UPDATE_MODE: érvénytelen frissítési mód: %s. Telepítéskor automatic (alapértelmezett: az ügynök a PrinterMS-ben, a szervezet vagy a hálózat beállításainál megadott frissítési szabályt követi), approval (helyi korlátozás: frissítés csak akkor települ, ha a szervezet egyik tagja kéri a PrinterMS-ben) vagy managed (helyi korlátozás: az ügynök nem frissíti magát, az új verziót az IT telepíti) adható meg.'; ;;
    hu:update_mode_automatic) _message_format='frissítési mód: automatic. Az ügynök a PrinterMS-ben, a szervezet vagy a hálózat beállításainál megadott frissítési szabályt követi.'; ;;
    hu:update_mode_approval) _message_format='frissítési mód: approval (helyi korlátozás). Ügynökfrissítés csak akkor települ, ha a szervezet egyik tagja kéri a PrinterMS-ben.'; ;;
    hu:update_mode_managed) _message_format='frissítési mód: managed (helyi korlátozás). Az ügynök nem frissíti magát; az új verziót az IT telepíti.'; ;;
    hu:existing_update_mode) _message_format='A DCA_UPDATE_MODE nem módosítja a meglévő beállítást; a frissítési mód a(z) %s fájl updates.mode mezőjében módosítható.'; ;;
    hu:macos_custom_data_dir_unsupported) _message_format='A beállított data_dir (%s) macOS alatt nem használható: az ügynök saját, korlátozott jogú fiókkal fut, és az állapotát csak itt tárolhatja: %s. Helyezze át oda az állapotfájlokat, és ezt az utat adja meg data_dir értékként az agent.json fájlban, majd futtassa újra a telepítőt. A futó telepítés nem változott.'; ;;
    hu:unsafe_binary_directory) _message_format='A(z) %s könyvtárat nem csak a root fiók írhatja (például egy Intel Mac gépen futó Homebrew miatt), így egy másik program kicserélhetné az ügynök programfájlját, amelyet a PrinterMS root jogú segédprogramjai futtatnak. Tegye a(z) %s könyvtárat a root tulajdonává úgy, hogy a csoport és mások ne írhassák (sudo chown root:wheel és chmod 755), vagy telepítse az ügynököt egy másik számítógépre. A telepítés nem módosított semmit.'; ;;
    hu:macos_service_account_unavailable) _message_format='Nincs szabad rendszerazonosító (400-499) a _printerms szolgáltatásfiókhoz. A futó telepítés nem változott.'; ;;
    hu:macos_state_move_failed) _message_format='A(z) %s állapotfájl nem helyezhető át az ügynök Data könyvtárába; az ügynök nem indult el. Futtassa újra a telepítőt.'; ;;
    en:range_example) _message_format='DCA_CIDRS: %s. Example: DCA_CIDRS=10.20.0.0/24,10.20.1.15 (comma-separated IPv4 addresses or /16 to /32 ranges).'; ;;
    en:range_limit) _message_format='at most 64 IP addresses or ranges can be specified'; ;;
    en:range_invalid) _message_format='invalid IPv4 address or range: %s'; ;;
    en:range_prefix_invalid) _message_format='invalid range: %s'; ;;
    en:range_prefix_bounds) _message_format='the range prefix must be between /16 and /32: %s'; ;;
    en:range_forbidden) _message_format='0.x.x.x, loopback (127.x.x.x), multicast (224.0.0.0/4) and 255.255.255.255 addresses cannot be scanned: %s'; ;;
    en:cleanup_start) _message_format='activation did not complete; removing the agent files...'; ;;
    en:cleanup_directory) _message_format='warning: data_dir is not a dedicated directory (%s); it was retained for safety.'; ;;
    en:cleanup_complete) _message_format='Activation did not complete. Installation stopped and the local agent files were removed.'; ;;
    en:retry_invitation) _message_format='Ask your PrinterMS administrator for a new installation invitation before trying again.'; ;;
    en:code_unavailable) _message_format='The activation code is not available yet. You can retrieve it later with:'; ;;
    en:code_background) _message_format='You can close this terminal: the agent keeps waiting and requests a new code when the current one expires.'; ;;
    en:uninstall_start) _message_format='stopping and removing the agent...'; ;;
    en:revoke_start) _message_format='revoking this computer’s access on the server...'; ;;
    en:state_retained) _message_format='The program and service were removed. Configuration and state were retained (PRINTERMS_KEEP_STATE=1):'; ;;
    en:reinstall_identity) _message_format='Run the installer again to resume with the same agent identity.'; ;;
    en:uninstall_complete) _message_format='The agent was fully removed: its service, program, configuration and state were deleted from this computer.'; ;;
    en:revoke_complete) _message_format='This computer’s access was revoked. You can confirm this on the Networks page in PrinterMS.'; ;;
    en:requested_ranges) _message_format='requested IP addresses and ranges: %s'; ;;
    en:existing_ranges) _message_format='DCA_CIDRS does not change an existing configuration. Change the monitored IP addresses in the network settings in PrinterMS.'; ;;
    en:sha256sum_or_shasum_is_required) _message_format='sha256sum or shasum is required.'; ;;
    en:please_run_the_verified_command_from_printerms_it_requests) _message_format='please run the verified command from PrinterMS; it requests sudo only after validating this installer.'; ;;
    en:curl_is_required_e_g_apt_get_install_curl) _message_format='curl is required (e.g. apt-get install curl / dnf install curl).'; ;;
    en:tar_is_required) _message_format='tar is required.'; ;;
    en:32_bit_arm_is_not_supported_install_a_64) _message_format='32-bit ARM is not supported. Install a 64-bit OS (arm64) on this device.'; ;;
    en:unsupported_architecture_s) _message_format='unsupported architecture: %s'; ;;
    en:no_systemd_found_use_the_docker_image_instead_see) _message_format='no systemd found. Use the Docker image instead (see the Agents page).'; ;;
    en:unsupported_os_s) _message_format='unsupported OS: %s'; ;;
    en:the_agent_is_installed_and_waits_for_activation) _message_format='the agent is installed and waits for activation ...'; ;;
    en:configured_data_dir_is_empty) _message_format='configured data_dir is empty.'; ;;
    en:configured_data_dir_must_be_an_absolute_path_s) _message_format='configured data_dir must be an absolute path: %s'; ;;
    en:configured_data_dir_contains_a_line_break) _message_format='configured data_dir contains a line break.'; ;;
    en:configured_data_dir_is_not_a_dedicated_state_directory) _message_format='configured data_dir is not a dedicated state directory: %s'; ;;
    en:configured_linux_data_dir_is_incompatible_with_the_hardened) _message_format='configured Linux data_dir is incompatible with the hardened service: %s'; ;;
    en:configured_data_dir_is_not_suitable_for_a_system) _message_format='configured data_dir is not suitable for a system launch daemon: %s'; ;;
    en:a_signed_agent_update_is_in_progress_retry_uninstall) _message_format='a signed agent update is in progress; retry uninstall after it completes.'; ;;
    en:note_data_dir_looks_non_dedicated_s_leaving_it) _message_format='note: data_dir looks non-dedicated (%s); leaving it. Remove it manually if intended.'; ;;
    en:printerms_download_base_must_be_an_https_url) _message_format='PRINTERMS_DOWNLOAD_BASE must be an HTTPS URL.'; ;;
    en:dca_server_url_permits_http_only_for_localhost_127) _message_format='DCA_SERVER_URL permits HTTP only for localhost, 127.0.0.1, or [::1].'; ;;
    en:dca_server_url_must_be_an_absolute_https_url) _message_format='DCA_SERVER_URL must be an absolute HTTPS URL, except for loopback-only local development.'; ;;
    en:dca_server_url_must_include_a_hostname) _message_format='DCA_SERVER_URL must include a hostname.'; ;;
    en:dca_server_url_contains_unsupported_url_characters) _message_format='DCA_SERVER_URL contains unsupported URL characters.'; ;;
    en:printerms_checksums_sha256_is_missing_or_invalid_copy_a) _message_format='PRINTERMS_CHECKSUMS_SHA256 is missing or invalid. Copy a fresh verified install command from PrinterMS.'; ;;
    en:downloading_s) _message_format='downloading %s ...'; ;;
    en:download_failed_s) _message_format='download failed: %s'; ;;
    en:verifying_checksum) _message_format='verifying checksum ...'; ;;
    en:checksums_txt_sha_256_mismatch_aborting) _message_format='checksums.txt SHA-256 mismatch. Aborting.'; ;;
    en:checksum_for_s_not_found_in_checksums_txt) _message_format='checksum for %s not found in checksums.txt'; ;;
    en:checksum_mismatch_expected_s_got_s_aborting) _message_format='checksum mismatch! expected %s got %s. Aborting.'; ;;
    en:checksum_ok) _message_format='checksum OK.'; ;;
    en:could_not_download_checksums_txt_refusing_to_install_an) _message_format='could not download checksums.txt; refusing to install an unverified binary.'; ;;
    en:extract_failed) _message_format='extract failed'; ;;
    en:binary_not_found_in_archive) _message_format='binary not found in archive'; ;;
    en:binary_in_archive_is_not_executable) _message_format='binary in archive is not executable'; ;;
    en:dca_enrollment_code_is_invalid_copy_a_fresh_code) _message_format='DCA_ENROLLMENT_CODE is invalid; copy a fresh code from the Agents page.'; ;;
    en:existing_config_is_invalid_the_running_installation_was_left) _message_format='existing config is invalid; the running installation was left untouched.'; ;;
    en:a_signed_agent_update_is_in_progress_retry_this) _message_format='a signed agent update is in progress; retry this installer after it completes.'; ;;
    en:existing_s_account_has_an_unexpected_primary_group) _message_format='existing %s account has an unexpected primary group.'; ;;
    en:existing_s_account_is_login_capable_refusing_to_reuse) _message_format='existing %s account is login-capable; refusing to reuse it.'; ;;
    en:writing_s) _message_format='writing %s ...'; ;;
    en:refreshing_the_unfinished_installation_with_the_new_invitation_ticket) _message_format='refreshing the unfinished installation with the new invitation ticket ...'; ;;
    en:existing_config_kept_upgrade_edit_s_to_change_settings) _message_format='existing config kept (upgrade). Edit %s to change settings.'; ;;
    en:waiting_for_approval_from_a_trusted_printerms_session) _message_format='waiting for approval from a trusted PrinterMS session ...'; ;;
    en:agent_activation_failed) _message_format='agent activation failed'; ;;
    en:installing_systemd_service) _message_format='installing systemd service ...'; ;;
    en:done_status_systemctl_status_s) _message_format='done. Status:  systemctl status %s'; ;;
    en:installing_launchd_daemon) _message_format='installing launchd daemon ...'; ;;
    en:done_the_agent_is_running_as_com_printerms_agent) _message_format='done. The agent is running as com.printerms.agent.'; ;;
    en:dca_install_token_is_invalid) _message_format='DCA_INSTALL_TOKEN is invalid: it must be 26 characters (A-Z, 2-7). Copy the command again from the install page.'; ;;
    en:using_the_install_link) _message_format='install link detected: the agent connects without an activation code'; ;;
    en:the_agent_is_installed_and_connects_with_the_install_link) _message_format='the agent is installed and connects with the install link ...'; ;;
    en:macos_13_or_newer_is_required_s) _message_format='This macOS (%s) is too old and is not supported by the PrinterMS agent. macOS 13 Ventura or newer is required. Update this Mac, or install the agent on another computer on the same network (Windows 10/11, Linux, Raspberry Pi or Docker). Nothing was changed.'; ;;
    en:install_failed_code) _message_format='Installation failed. Error code: %s. Please tell this code to your service provider.'; ;;
    en:install_link_not_connected_code) _message_format='The agent is installed but has not connected with the install link yet. Error code: %s. Please tell this code to your service provider.'; ;;
    en:update_mode_invalid) _message_format='DCA_UPDATE_MODE: invalid update mode: %s. At install time use automatic (the default: the agent follows the update setting of the organization or network in PrinterMS), approval (a local restriction: an update installs only when a member of the organization requests it in PrinterMS) or managed (a local restriction: the agent never updates itself; IT installs new versions).'; ;;
    en:update_mode_automatic) _message_format='update mode: automatic. The agent follows the update setting of the organization or network in PrinterMS.'; ;;
    en:update_mode_approval) _message_format='update mode: approval (local restriction). An agent update installs only when a member of the organization requests it in PrinterMS.'; ;;
    en:update_mode_managed) _message_format='update mode: managed (local restriction). The agent never updates itself; IT installs new versions.'; ;;
    en:existing_update_mode) _message_format='DCA_UPDATE_MODE does not change an existing configuration; change updates.mode in %s.'; ;;
    en:macos_custom_data_dir_unsupported) _message_format='The configured data_dir (%s) cannot be used on macOS: the agent runs under its own restricted account and keeps its state only in %s. Move the state files there, set that path as data_dir in agent.json, then run the installer again. The running installation was left unchanged.'; ;;
    en:unsafe_binary_directory) _message_format='%s is writable by a non-root account (for example a Homebrew installation on an Intel Mac), so another program could replace the agent binary that the root PrinterMS helpers run. Make %s root-owned and not group- or world-writable (sudo chown root:wheel and chmod 755), or install the agent on another computer. Nothing was installed.'; ;;
    en:macos_service_account_unavailable) _message_format='No free system ID (400-499) is left for the _printerms service account. The running installation was left unchanged.'; ;;
    en:macos_state_move_failed) _message_format='The state file %s could not be moved into the agent'\''s Data directory; the agent was not started. Run the installer again.'; ;;
    *) return 1 ;;
  esac
  printf "$_message_format" "$@"
}

PRINTERMS_LANGUAGE="${PRINTERMS_LANGUAGE:-hu}"
case "$PRINTERMS_LANGUAGE" in
  hu|en) ;;
  *) die 'Unsupported PRINTERMS_LANGUAGE. Use hu or en.' ;;
esac
export PRINTERMS_LANGUAGE
# END GENERATED INSTALLER MESSAGES

has_valid_port_suffix() {
  case "$1" in
    "") return 0 ;;
    :*)
      _port=${1#:}
      [ -n "$_port" ] || return 1
      case "$_port" in *[!0-9]*) return 1 ;; esac
      return 0
      ;;
    *) return 1 ;;
  esac
}

# ADR-0132
is_loopback_http_server_url() {
  case "$1" in
    http://*) _authority=${1#http://}; _authority=${_authority%%/*} ;;
    *) return 1 ;;
  esac

  case "$_authority" in
    localhost*) has_valid_port_suffix "${_authority#localhost}" ;;
    127.0.0.1*) has_valid_port_suffix "${_authority#127.0.0.1}" ;;
    \[::1\]*) has_valid_port_suffix "${_authority#\[::1\]}" ;;
    *) return 1 ;;
  esac
}

# ADR-0132
normalize_install_token() {
  _install_token=$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')
  [ "${#_install_token}" -eq 26 ] || die "$(installer_message dca_install_token_is_invalid)"
  case "$_install_token" in
    *[!A-Z2-7]*) die "$(installer_message dca_install_token_is_invalid)" ;;
  esac
  printf '%s' "$_install_token"
}

# ADR-0132
validate_server_url() {
  case "$SERVER_URL" in
    https://?*) ;;
    http://?*) is_loopback_http_server_url "$SERVER_URL" || die "$(installer_message dca_server_url_permits_http_only_for_localhost_127)" ;;
    *) die "$(installer_message dca_server_url_must_be_an_absolute_https_url)" ;;
  esac
  case "${SERVER_URL#https://}" in
    ""|/*) die "$(installer_message dca_server_url_must_include_a_hostname)" ;;
  esac
  SERVER_URL_WITHOUT_IPV6_BRACKETS=$(printf '%s' "$SERVER_URL" | tr -d '[]')
  case "$SERVER_URL_WITHOUT_IPV6_BRACKETS" in
    *[!A-Za-z0-9:/._~-]*) die "$(installer_message dca_server_url_contains_unsupported_url_characters)" ;;
  esac
}

step() { INSTALL_STEP=$1; }

# ADR-0132
report_install_failure() {
  [ -n "$INSTALL_TOKEN" ] && [ -n "$REPORT_SERVER_URL" ] || return 0
  command -v curl >/dev/null 2>&1 || return 0
  printf 'header = "Authorization: Bearer %s"\n' "$INSTALL_TOKEN" |
    curl -sS -o /dev/null --connect-timeout 3 --max-time 5 -X POST -H 'Content-Type: application/json' \
      --data "{\"code\":\"$1\"}" -K - "$REPORT_SERVER_URL/api/v1/public/dca/install-link/setup-failure" \
      >/dev/null 2>&1 || true
}

# ADR-0132
report_unjoined_install_link() {
  [ -n "$INSTALL_TOKEN" ] && [ -z "$ENROLL_CODE" ] || return 0
  [ ! -s "$RUNTIME_DATA_DIR/device_token" ] || return 0
  log "$(installer_message install_link_not_connected_code PMS-S019)" >&2
  report_install_failure PMS-S019
}

# ADR-0132
install_update_mode() {
  _update_mode=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
  case "$_update_mode" in
    ""|approval|automatic|managed) printf '%s' "$_update_mode" ;;
    *) die "$(installer_message update_mode_invalid "$1")" ;;
  esac
}

scan_range_invalid() {
  die "$(installer_message range_example "$1")"
}

# ADR-0132
scan_ranges_json() {
  [ "${#1}" -le 2048 ] || scan_range_invalid "$(installer_message range_limit)"
  _ranges_json=""
  _ranges_seen=","
  _ranges_count=0
  _ranges_rest="$1,"
  while [ -n "$_ranges_rest" ]; do
    _item=${_ranges_rest%%,*}
    _ranges_rest=${_ranges_rest#*,}
    _item=$(printf '%s' "$_item" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    [ -n "$_item" ] || continue
    case "$_item" in
      *[!0-9./]*|*/*/*|.*|*.|*..*) scan_range_invalid "$(installer_message range_invalid "$_item")" ;;
    esac
    _address=${_item%%/*}
    _bits=""
    case "$_item" in */*) _bits=${_item#*/} ;; esac
    case "$_address" in
      *.*.*.*.*) scan_range_invalid "$(installer_message range_invalid "$_item")" ;;
      *.*.*.*) ;;
      *) scan_range_invalid "$(installer_message range_invalid "$_item")" ;;
    esac
    _o1=${_address%%.*}; _o_rest=${_address#*.}
    _o2=${_o_rest%%.*}; _o_rest=${_o_rest#*.}
    _o3=${_o_rest%%.*}; _o4=${_o_rest#*.}
    for _octet in "$_o1" "$_o2" "$_o3" "$_o4"; do
      case "$_octet" in
        ""|*[!0-9]*|0?*|????*) scan_range_invalid "$(installer_message range_invalid "$_item")" ;;
      esac
      [ "$_octet" -le 255 ] || scan_range_invalid "$(installer_message range_invalid "$_item")"
    done
    if [ -n "$_bits" ] || [ "$_item" != "$_address" ]; then
      case "$_bits" in
        ""|*[!0-9]*|0*|???*) scan_range_invalid "$(installer_message range_prefix_invalid "$_item")" ;;
      esac
      if [ "$_bits" -lt 16 ] || [ "$_bits" -gt 32 ]; then
        scan_range_invalid "$(installer_message range_prefix_bounds "$_item")"
      fi
      _host_bits=$((32 - _bits))
      _block=1
      while [ "$_host_bits" -gt 0 ]; do _block=$((_block * 2)); _host_bits=$((_host_bits - 1)); done
      _value=$(( ((_o1 * 256 + _o2) * 256 + _o3) * 256 + _o4 ))
      _value=$(( _value / _block * _block ))
      _o1=$((_value / 16777216)); _o2=$((_value / 65536 % 256)); _o3=$((_value / 256 % 256)); _o4=$((_value % 256))
      _canonical="$_o1.$_o2.$_o3.$_o4/$_bits"
    else
      _canonical="$_o1.$_o2.$_o3.$_o4"
    fi
    if [ "$_o1" -eq 0 ] || [ "$_o1" -eq 127 ] || { [ "$_o1" -ge 224 ] && [ "$_o1" -le 239 ]; } ||
      [ "$_o1.$_o2.$_o3.$_o4" = 255.255.255.255 ]; then
      scan_range_invalid "$(installer_message range_forbidden "$_item")"
    fi
    case "$_ranges_seen" in *",$_canonical,"*) continue ;; esac
    _ranges_seen="$_ranges_seen$_canonical,"
    _ranges_count=$((_ranges_count + 1))
    [ "$_ranges_count" -le 64 ] || scan_range_invalid "$(installer_message range_limit)"
    if [ -n "$_ranges_json" ]; then _ranges_json="$_ranges_json, "; fi
    _ranges_json="$_ranges_json\"$_canonical\""
  done
  printf '%s' "$_ranges_json"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    die "$(installer_message sha256sum_or_shasum_is_required)"
  fi
}

stop_service() {
  if [ "$GOOS" = linux ]; then
    systemctl stop "$SERVICE_NAME" 2>/dev/null || true
  else
    launchctl bootout system "$PLIST_PATH" 2>/dev/null || launchctl unload "$PLIST_PATH" 2>/dev/null || true
  fi
}

cleanup_unapproved_installation() {
  _cleanup_data_dir=${RUNTIME_DATA_DIR:-$DATA_DIR}
  [ ! -s "$_cleanup_data_dir/device_token" ] || return 0

  log "$(installer_message cleanup_start)"
  stop_service
  if [ "$GOOS" = linux ]; then
    systemctl disable --now printerms-agent-decommission.path 2>/dev/null || true
    systemctl disable --now printerms-agent-update.path 2>/dev/null || true
    systemctl disable "$SERVICE_NAME" 2>/dev/null || true
    rm -f "$UNIT_PATH" "$HELPER_UNIT_PATH" "$HELPER_PATH_UNIT" "$UPDATE_HELPER_UNIT_PATH" "$UPDATE_HELPER_PATH_UNIT"
    systemctl daemon-reload 2>/dev/null || true
    rm -rf /var/lib/printerms-agent-update
  else
    launchctl bootout system/com.printerms.agent.update 2>/dev/null || true
    launchctl bootout system/com.printerms.agent.decommission 2>/dev/null || true
    rm -f "$PLIST_PATH" "$UPDATE_PLIST_PATH" "$DECOMMISSION_PLIST_PATH"
    rm -rf "$DARWIN_UPDATE_ROOT" "$DARWIN_RUNTIME_DIR"
  fi
  rm -f "$BIN_PATH"
  rm -rf "$CONFIG_DIR"
  case "$_cleanup_data_dir" in
    ""|/|/root|/root/*|/home|/home/*|/Users|/Users/*|/etc|/etc/*|/var|/var/lib|/var/log|/var/cache|/usr|/usr/*|/opt|/tmp|/tmp/*|/private|/private/tmp|/private/tmp/*|/run|/run/*|/bin|/bin/*|/sbin|/sbin/*|/boot|/boot/*|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*|/System|/System/*|/Applications|/Applications/*|/Library|"/Library/Application Support"|/Volumes)
      log "$(installer_message cleanup_directory "$_cleanup_data_dir")" ;;
    *)
      [ "$_cleanup_data_dir" = "$CONFIG_DIR" ] || rm -rf "$_cleanup_data_dir" ;;
  esac
  if [ "$GOOS" = linux ]; then
    userdel "$SERVICE_USER" >/dev/null 2>&1 || true
    groupdel "$SERVICE_USER" >/dev/null 2>&1 || true
  else
    dscl . -delete /Users/_printerms >/dev/null 2>&1 || true
    dscl . -delete /Groups/_printerms >/dev/null 2>&1 || true
  fi
  log "$(installer_message cleanup_complete)"
  log "$(installer_message retry_invitation)"
}

show_activation_code() {
  [ ! -s "$RUNTIME_DATA_DIR/device_token" ] || return 0
  [ -z "$ENROLL_CODE" ] || return 0
  if [ -n "$INSTALL_TOKEN" ]; then
    log "$(installer_message the_agent_is_installed_and_connects_with_the_install_link)"
  else
    log "$(installer_message the_agent_is_installed_and_waits_for_activation)"
  fi
  if ! "$@" env PRINTERMS_LANGUAGE="$PRINTERMS_LANGUAGE" "$BIN_PATH" --config "$CONFIG_PATH" --activation-code; then
    log "$(installer_message code_unavailable)"
    log "  sudo env PRINTERMS_LANGUAGE=$PRINTERMS_LANGUAGE \"$BIN_PATH\" --config \"$CONFIG_PATH\" --activation-code"
    return 0
  fi
  [ ! -s "$RUNTIME_DATA_DIR/device_token" ] || return 0
  log "$(installer_message code_background)"
}

on_exit() {
  _exit_status=$?
  if [ "$_exit_status" -ne 0 ] && [ "$ACTIVATION_IN_PROGRESS" = 1 ]; then
    cleanup_unapproved_installation
  fi
  [ -z "$TMP" ] || rm -rf "$TMP"
  if [ "$_exit_status" -ne 0 ] && [ -n "$INSTALL_TOKEN" ] && [ -n "$INSTALL_STEP" ]; then
    log "$(installer_message install_failed_code "$INSTALL_STEP")" >&2
    report_install_failure "$INSTALL_STEP"
  fi
  exit "$_exit_status"
}

# ADR-0132
read_data_dir() {
  if [ -f "$CONFIG_PATH" ]; then
    if [ -x "$BIN_PATH" ]; then
      _d=$(DCA_SERVER_URL= DCA_ENROLLMENT_CODE= DCA_DATA_DIR= DCA_TIMEZONE= DCA_RUNTIME_MODE= DCA_UPDATE_MODE= DCA_CIDRS= \
        "$BIN_PATH" --config "$CONFIG_PATH" --print-data-dir 2>/dev/null) || _d=""
      if [ -n "$_d" ]; then printf '%s' "$_d"; return; fi
    fi
    _d=$(sed -n 's/.*"data_dir"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_PATH" | head -1)
    if [ -n "$_d" ]; then printf '%s' "$_d"; return; fi
  fi
  printf '%s' "$DATA_DIR"
}

# ADR-0132
validate_service_data_dir() {
  _d=$1
  [ -n "$_d" ] || die "$(installer_message configured_data_dir_is_empty)"
  case "$_d" in
    /*) ;;
    *) die "$(installer_message configured_data_dir_must_be_an_absolute_path_s "$_d")" ;;
  esac
  _single_line=$(printf '%s' "$_d" | tr -d '\r\n')
  [ "$_single_line" = "$_d" ] || die "$(installer_message configured_data_dir_contains_a_line_break)"
  case "$_d" in
    /|/etc|/etc/*|/usr|/usr/*|/bin|/bin/*|/sbin|/sbin/*|/boot|/boot/*|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      die "$(installer_message configured_data_dir_is_not_a_dedicated_state_directory "$_d")" ;;
  esac
  if [ "$GOOS" = linux ]; then
    case "$_d" in
      /root|/root/*|/home|/home/*|/tmp|/tmp/*|/run|/run/*|/var|/var/lib|/var/log|/var/cache|/opt|*[!A-Za-z0-9_./-]*)
        die "$(installer_message configured_linux_data_dir_is_incompatible_with_the_hardened "$_d")" ;;
    esac
  else
    case "$_d" in
      /Users|/Users/*|/private|/private/tmp|/private/tmp/*|/System|/System/*|/Applications|/Applications/*|/Library|"/Library/Application Support"|/Volumes)
        die "$(installer_message configured_data_dir_is_not_suitable_for_a_system "$_d")" ;;
    esac
  fi
}

darwin_free_service_id() {
  _used_ids=$( { dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID; } 2>/dev/null | awk '{print $2}')
  _candidate_id=499
  while [ "$_candidate_id" -ge 400 ]; do
    if ! printf '%s\n' "$_used_ids" | grep -qx "$_candidate_id"; then
      printf '%s' "$_candidate_id"
      return 0
    fi
    _candidate_id=$((_candidate_id - 1))
  done
  return 1
}

# ADR-0132
ensure_darwin_service_account() {
  if dscl . -read /Users/_printerms UniqueID >/dev/null 2>&1; then
    _account_uid=$(dscl . -read /Users/_printerms UniqueID 2>/dev/null | awk '{print $2}')
    _account_gid=$(dscl . -read /Users/_printerms PrimaryGroupID 2>/dev/null | awk '{print $2}')
    _account_shell=$(dscl . -read /Users/_printerms UserShell 2>/dev/null | awk '{print $2}')
    _group_gid=$(dscl . -read /Groups/_printerms PrimaryGroupID 2>/dev/null | awk '{print $2}')
    case "$_account_uid" in
      ""|*[!0-9]*) die "$(installer_message existing_s_account_is_login_capable_refusing_to_reuse _printerms)" ;;
    esac
    if [ "$_account_uid" -le 0 ] || [ "$_account_uid" -ge 500 ] || [ "$_account_shell" != /usr/bin/false ]; then
      die "$(installer_message existing_s_account_is_login_capable_refusing_to_reuse _printerms)"
    fi
    if [ -z "$_group_gid" ] || [ "$_account_gid" != "$_group_gid" ]; then
      die "$(installer_message existing_s_account_has_an_unexpected_primary_group _printerms)"
    fi
    return 0
  fi
  _service_id=$(darwin_free_service_id) || die "$(installer_message macos_service_account_unavailable)"
  if ! dscl . -read /Groups/_printerms PrimaryGroupID >/dev/null 2>&1; then
    dscl . -create /Groups/_printerms
    dscl . -create /Groups/_printerms PrimaryGroupID "$_service_id"
    dscl . -create /Groups/_printerms RealName "PrinterMS Agent"
    dscl . -create /Groups/_printerms Password '*'
  fi
  _group_gid=$(dscl . -read /Groups/_printerms PrimaryGroupID | awk '{print $2}')
  dscl . -create /Users/_printerms
  dscl . -create /Users/_printerms UniqueID "$_service_id"
  dscl . -create /Users/_printerms PrimaryGroupID "$_group_gid"
  dscl . -create /Users/_printerms UserShell /usr/bin/false
  dscl . -create /Users/_printerms NFSHomeDirectory /var/empty
  dscl . -create /Users/_printerms RealName "PrinterMS Agent"
  dscl . -create /Users/_printerms Password '*'
  dscl . -create /Users/_printerms IsHidden 1
}

# ADR-0132
own_darwin_state() {
  for _own_entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
    [ -e "$_own_entry" ] || [ -L "$_own_entry" ] || continue
    case "${_own_entry##*/}" in agent.json|Data) continue ;; esac
    chown -R -P _printerms:_printerms "$_own_entry"
  done
}

# ADR-0132
migrate_darwin_state() {
  _migrate_src=$1
  _migrate_dst=$2
  for _migrate_entry in "$_migrate_src"/* "$_migrate_src"/.[!.]* "$_migrate_src"/..?*; do
    [ -e "$_migrate_entry" ] || [ -L "$_migrate_entry" ] || continue
    [ "$_migrate_entry" != "$_migrate_dst" ] || continue
    _migrate_name=${_migrate_entry##*/}
    [ "$_migrate_name" != agent.json ] || continue
    if [ -e "$_migrate_dst/$_migrate_name" ] || [ -L "$_migrate_dst/$_migrate_name" ]; then
      continue
    fi
    mv "$_migrate_entry" "$_migrate_dst/$_migrate_name" || die "$(installer_message macos_state_move_failed "$_migrate_name")"
  done
}

# ADR-0132
set_config_data_dir() {
  _setdir_config=$1
  _setdir_value=$2
  case "$_setdir_value" in
    *[\"\\\|\&]*) die "$(installer_message configured_data_dir_is_not_a_dedicated_state_directory "$_setdir_value")" ;;
  esac
  _setdir_tmp="$_setdir_config.datadir.$$"
  if grep -q '"data_dir"' "$_setdir_config"; then
    sed "s|\"data_dir\"[[:space:]]*:[[:space:]]*\"[^\"]*\"|\"data_dir\": \"$_setdir_value\"|" "$_setdir_config" >"$_setdir_tmp"
  else
    awk -v value="$_setdir_value" '!done && index($0, "{") {
      at = index($0, "{")
      $0 = substr($0, 1, at) " \"data_dir\": \"" value "\"," substr($0, at + 1)
      done = 1
    }
    { print }' "$_setdir_config" >"$_setdir_tmp"
  fi
  cat "$_setdir_tmp" >"$_setdir_config"
  rm -f "$_setdir_tmp"
}

uninstall() {
  log "$(installer_message uninstall_start)"
  if [ "$GOOS" = darwin ] && launchctl print system/com.printerms.agent.update 2>/dev/null | grep -q 'state = running'; then
    die "$(installer_message a_signed_agent_update_is_in_progress_retry_uninstall)"
  fi
  stop_service

  RESOLVED_DATA_DIR=$(read_data_dir)

  if [ "${PRINTERMS_KEEP_STATE:-0}" != 1 ] && [ -x "$BIN_PATH" ] && [ -f "$CONFIG_PATH" ]; then
    log "$(installer_message revoke_start)"
    if [ "$GOOS" = darwin ] && [ "$RESOLVED_DATA_DIR" = "$DATA_DIR" ] && id -u _printerms >/dev/null 2>&1; then
      sudo -u _printerms "$BIN_PATH" --config "$CONFIG_PATH" --revoke >/dev/null 2>&1 || true
    else
      "$BIN_PATH" --config "$CONFIG_PATH" --revoke >/dev/null 2>&1 || true
    fi
  fi

  if [ "$GOOS" = linux ]; then
    systemctl disable --now printerms-agent-decommission.path 2>/dev/null || true
    systemctl disable --now printerms-agent-update.path 2>/dev/null || true
    systemctl disable "$SERVICE_NAME" 2>/dev/null || true
    rm -f "$UNIT_PATH" "$HELPER_UNIT_PATH" "$HELPER_PATH_UNIT" "$UPDATE_HELPER_UNIT_PATH" "$UPDATE_HELPER_PATH_UNIT"
    systemctl daemon-reload 2>/dev/null || true
  else
    launchctl bootout system/com.printerms.agent.update 2>/dev/null || true
    launchctl bootout system/com.printerms.agent.decommission 2>/dev/null || true
    rm -f "$PLIST_PATH" "$UPDATE_PLIST_PATH" "$DECOMMISSION_PLIST_PATH"
  fi
  rm -f "$BIN_PATH"
  if [ "$GOOS" = linux ]; then
    rm -rf /var/lib/printerms-agent-update
  else
    rm -rf "$DARWIN_UPDATE_ROOT" "$DARWIN_RUNTIME_DIR"
  fi

  if [ "${PRINTERMS_KEEP_STATE:-0}" = 1 ]; then
    log "$(installer_message state_retained)"
    log "  $CONFIG_DIR"
    log "  $RESOLVED_DATA_DIR"
    log "$(installer_message reinstall_identity)"
    exit 0
  fi

  rm -rf "$CONFIG_DIR"
  case "$RESOLVED_DATA_DIR" in
    ""|/|/root|/root/*|/home|/home/*|/Users|/Users/*|/etc|/etc/*|/var|/usr|/usr/*|/opt|/tmp|/tmp/*|/private/tmp|/private/tmp/*|/run|/run/*|/bin|/bin/*|/sbin|/sbin/*|/boot|/boot/*|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*|/System|/System/*|/Library|"$HOME")
      log "$(installer_message note_data_dir_looks_non_dedicated_s_leaving_it "$RESOLVED_DATA_DIR")" ;;
    *)
      rm -rf "$RESOLVED_DATA_DIR" ;;
  esac

  if [ "$GOOS" = linux ]; then
    userdel "$SERVICE_USER" >/dev/null 2>&1 || true
    groupdel "$SERVICE_USER" >/dev/null 2>&1 || true
  else
    dscl . -delete /Users/_printerms >/dev/null 2>&1 || true
    dscl . -delete /Groups/_printerms >/dev/null 2>&1 || true
  fi

  log "$(installer_message uninstall_complete)"
  log "$(installer_message revoke_complete)"
  exit 0
}

INSTALL_STEP=""
REPORT_SERVER_URL=""
ACTIVATION_IN_PROGRESS=0
TMP=""

if [ -n "$INSTALL_TOKEN_FILE" ]; then
  if [ -z "$INSTALL_TOKEN" ] && [ -f "$INSTALL_TOKEN_FILE" ] && [ ! -h "$INSTALL_TOKEN_FILE" ]; then
    IFS= read -r INSTALL_TOKEN < "$INSTALL_TOKEN_FILE" || true
  fi
  rm -f "$INSTALL_TOKEN_FILE"
  [ -n "$INSTALL_TOKEN" ] || [ "$ACTION" = uninstall ] || die "$(installer_message dca_install_token_is_invalid)"
fi

if [ "$ACTION" != uninstall ]; then
  if [ -n "$INSTALL_TOKEN" ]; then
    INSTALL_TOKEN=$(normalize_install_token "$INSTALL_TOKEN") || exit 1
  fi
  validate_server_url
  REPORT_SERVER_URL=${SERVER_URL%/}
  trap 'on_exit' EXIT
  trap 'INSTALL_STEP=PMS-S020; exit 130' HUP INT TERM
fi

step PMS-S001
[ "$(id -u)" -eq 0 ] || die "$(installer_message please_run_the_verified_command_from_printerms_it_requests)"
step PMS-S002
command -v curl >/dev/null 2>&1 || die "$(installer_message curl_is_required_e_g_apt_get_install_curl)"
command -v tar  >/dev/null 2>&1 || die "$(installer_message tar_is_required)"

OS="$(uname -s)"
ARCH="$(uname -m)"
step PMS-S003
case "$ARCH" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7l|armv6l) die "$(installer_message 32_bit_arm_is_not_supported_install_a_64)" ;;
  *) die "$(installer_message unsupported_architecture_s "$ARCH")" ;;
esac

step PMS-S005
path_owner_group_mode() {
  stat -c '%u %g %a' -- "$1" 2>/dev/null || stat -f '%u %g %Lp' -- "$1" 2>/dev/null
}

# ADR-0132
unsafe_binary_directory() {
  _check_dir=$1
  while :; do
    if [ -L "$_check_dir" ]; then
      printf '%s' "$_check_dir"
      return 0
    fi
    if [ -d "$_check_dir" ]; then
      _check_stat=$(path_owner_group_mode "$_check_dir") || { printf '%s' "$_check_dir"; return 0; }
      # shellcheck disable=SC2086 # split "UID GID MODE"
      set -- $_check_stat
      _check_mode=$((0$3))
      if [ "$1" != 0 ] || [ $((_check_mode & 2)) -ne 0 ] || { [ $((_check_mode & 16)) -ne 0 ] && [ "$2" != 0 ]; }; then
        printf '%s' "$_check_dir"
        return 0
      fi
    fi
    [ "$_check_dir" != / ] || return 0
    _check_dir=$(dirname "$_check_dir")
  done
}

case "$OS" in
  Linux)
    step PMS-S004
    command -v systemctl >/dev/null 2>&1 || die "$(installer_message no_systemd_found_use_the_docker_image_instead_see)"
    GOOS=linux
    BIN_PATH=/usr/local/bin/printerms-agent
    CONFIG_DIR=/etc/printerms-agent
    DATA_DIR=/var/lib/printerms-agent
    UNIT_PATH=/etc/systemd/system/printerms-agent.service
    HELPER_UNIT_PATH=/etc/systemd/system/printerms-agent-decommission.service
    HELPER_PATH_UNIT=/etc/systemd/system/printerms-agent-decommission.path
    UPDATE_HELPER_UNIT_PATH=/etc/systemd/system/printerms-agent-update.service
    UPDATE_HELPER_PATH_UNIT=/etc/systemd/system/printerms-agent-update.path
    ;;
  # ADR-0132
  Darwin)
    GOOS=darwin
    BIN_PATH=/usr/local/bin/printerms-agent
    _unsafe_dir=$(unsafe_binary_directory "$(dirname "$BIN_PATH")")
    [ -z "$_unsafe_dir" ] || die "$(installer_message unsafe_binary_directory "$_unsafe_dir" "$_unsafe_dir")"
    CONFIG_DIR="/Library/Application Support/PrinterMS/Agent"
    DATA_DIR="$CONFIG_DIR/Data"
    PLIST_PATH=/Library/LaunchDaemons/com.printerms.agent.plist
    UPDATE_PLIST_PATH=/Library/LaunchDaemons/com.printerms.agent.update.plist
    DECOMMISSION_PLIST_PATH=/Library/LaunchDaemons/com.printerms.agent.decommission.plist
    DARWIN_UPDATE_ROOT="/Library/Application Support/PrinterMS/AgentUpdate"
    DARWIN_RUNTIME_DIR="/Library/Application Support/PrinterMS/AgentRuntime"
    DARWIN_SERVICE_USER=_printerms
    ;;
  *) die "$(installer_message unsupported_os_s "$OS")" ;;
esac
CONFIG_PATH="$CONFIG_DIR/agent.json"

[ "$ACTION" = uninstall ] && uninstall

step PMS-S002
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || die "$(installer_message sha256sum_or_shasum_is_required)"
step PMS-S006
if [ "$GOOS" = darwin ]; then
  MACOS_VERSION=$(sw_vers -productVersion 2>/dev/null || true)
  case "${MACOS_VERSION%%.*}" in
    ""|*[!0-9]*) ;;
    *) [ "${MACOS_VERSION%%.*}" -ge 13 ] || die "$(installer_message macos_13_or_newer_is_required_s "$MACOS_VERSION")" ;;
  esac
fi
step PMS-S007
case "$DOWNLOAD_BASE" in
  https://*) ;;
  *) die "$(installer_message printerms_download_base_must_be_an_https_url)" ;;
esac
step PMS-S008
CIDRS_JSON=""
CIDRS_CONFIG_LINE=""
if [ -n "$REQUESTED_CIDRS" ]; then
  CIDRS_JSON=$(scan_ranges_json "$REQUESTED_CIDRS") || exit 1
  if [ -n "$CIDRS_JSON" ]; then
    CIDRS_CONFIG_LINE="
  \"cidrs\": [$CIDRS_JSON],"
    log "$(installer_message requested_ranges "$CIDRS_JSON")"
  fi
fi
step PMS-S007
UPDATE_MODE_CHOICE=$(install_update_mode "$REQUESTED_UPDATE_MODE") || exit 1
UPDATE_MODE=${UPDATE_MODE_CHOICE:-automatic}
[ "${#CHECKSUMS_SHA256}" -eq 64 ] || die "$(installer_message printerms_checksums_sha256_is_missing_or_invalid_copy_a)"
case "$CHECKSUMS_SHA256" in
  *[!0-9a-fA-F]*) die "$(installer_message printerms_checksums_sha256_is_missing_or_invalid_copy_a)" ;;
esac
ARCHIVE="printerms-agent_${GOOS}_${ARCH}.tar.gz"
URL="$DOWNLOAD_BASE/$ARCHIVE"
SUMS_URL="$DOWNLOAD_BASE/checksums.txt"

step PMS-S017
TMP="$(mktemp -d)"

step PMS-S009
log "$(installer_message downloading_s "$ARCHIVE")"
curl -fsSL "$URL" -o "$TMP/$ARCHIVE" || die "$(installer_message download_failed_s "$URL")"

step PMS-S010
log "$(installer_message verifying_checksum)"
if curl -fsSL "$SUMS_URL" -o "$TMP/checksums.txt" 2>/dev/null; then
  step PMS-S011
  ACTUAL_SUMS="$(sha256_file "$TMP/checksums.txt")"
  [ "$(printf '%s' "$CHECKSUMS_SHA256" | tr 'A-F' 'a-f')" = "$ACTUAL_SUMS" ] || die "$(installer_message checksums_txt_sha_256_mismatch_aborting)"
  EXPECTED="$(grep " $ARCHIVE\$" "$TMP/checksums.txt" | awk '{print $1}' | head -1)"
  [ -n "$EXPECTED" ] || die "$(installer_message checksum_for_s_not_found_in_checksums_txt "$ARCHIVE")"
  ACTUAL="$(sha256_file "$TMP/$ARCHIVE")"
  [ "$EXPECTED" = "$ACTUAL" ] || die "$(installer_message checksum_mismatch_expected_s_got_s_aborting "$EXPECTED" "$ACTUAL")"
  log "$(installer_message checksum_ok)"
else
  step PMS-S010
  die "$(installer_message could_not_download_checksums_txt_refusing_to_install_an)"
fi

step PMS-S012
tar -xzf "$TMP/$ARCHIVE" -C "$TMP" || die "$(installer_message extract_failed)"
[ -f "$TMP/printerms-agent" ] || die "$(installer_message binary_not_found_in_archive)"
[ -x "$TMP/printerms-agent" ] || die "$(installer_message binary_in_archive_is_not_executable)"

step PMS-S007
if [ ! -f "$CONFIG_PATH" ] && [ -n "$ENROLL_CODE" ]; then
  [ "${#ENROLL_CODE}" -eq 32 ] || die "$(installer_message dca_enrollment_code_is_invalid_copy_a_fresh_code)"
  case "$ENROLL_CODE" in
    *[!A-Z2-7]*) die "$(installer_message dca_enrollment_code_is_invalid_copy_a_fresh_code)" ;;
  esac
fi

step PMS-S013
RUNTIME_DATA_DIR="$DATA_DIR"
if [ -f "$CONFIG_PATH" ]; then
  RUNTIME_DATA_DIR=$(DCA_SERVER_URL= DCA_ENROLLMENT_CODE= DCA_DATA_DIR= DCA_TIMEZONE= DCA_RUNTIME_MODE= DCA_UPDATE_MODE= DCA_CIDRS= \
    "$TMP/printerms-agent" --config "$CONFIG_PATH" --print-data-dir) ||
    die "$(installer_message existing_config_is_invalid_the_running_installation_was_left)"
fi
step PMS-S014
validate_service_data_dir "$RUNTIME_DATA_DIR"
if [ "$GOOS" = darwin ]; then
  case "$RUNTIME_DATA_DIR" in
    "$CONFIG_DIR"|"$DATA_DIR") ;;
    *) die "$(installer_message macos_custom_data_dir_unsupported "$RUNTIME_DATA_DIR" "$DATA_DIR")" ;;
  esac
fi

step PMS-S015
if [ "$GOOS" = linux ] && systemctl is-active --quiet printerms-agent-update.service; then
  die "$(installer_message a_signed_agent_update_is_in_progress_retry_this)"
fi
if [ "$GOOS" = darwin ] && launchctl print system/com.printerms.agent.update 2>/dev/null | grep -q 'state = running'; then
  die "$(installer_message a_signed_agent_update_is_in_progress_retry_this)"
fi
if [ "$GOOS" = darwin ]; then
  ensure_darwin_service_account
fi
stop_service
step PMS-S016
if [ "$GOOS" = linux ]; then
  if ! getent group "$SERVICE_USER" >/dev/null 2>&1; then groupadd --system "$SERVICE_USER"; fi
  if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    NOLOGIN=/usr/sbin/nologin
    [ -x "$NOLOGIN" ] || NOLOGIN=/sbin/nologin
    [ -x "$NOLOGIN" ] || NOLOGIN=/bin/false
    useradd --system --gid "$SERVICE_USER" --home-dir "$DATA_DIR" --no-create-home --shell "$NOLOGIN" "$SERVICE_USER"
  else
    [ "$(id -gn "$SERVICE_USER")" = "$SERVICE_USER" ] || die "$(installer_message existing_s_account_has_an_unexpected_primary_group "$SERVICE_USER")"
    _service_shell=$(getent passwd "$SERVICE_USER" | awk -F: '{print $7}')
    case "$_service_shell" in */nologin|*/false) ;; *) die "$(installer_message existing_s_account_is_login_capable_refusing_to_reuse "$SERVICE_USER")" ;; esac
  fi
  step PMS-S017
  install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 700 "$RUNTIME_DATA_DIR"
  install -d -m 750 "$CONFIG_DIR"
else
  install -d -o root -g wheel -m 700 "$CONFIG_DIR"
  own_darwin_state "$CONFIG_DIR"
  install -d -o _printerms -g _printerms -m 700 "$DATA_DIR"
  migrate_darwin_state "$CONFIG_DIR" "$DATA_DIR"
  RUNTIME_DATA_DIR="$DATA_DIR"
fi
install -d -m 755 "$(dirname "$BIN_PATH")"
install -m 755 "$TMP/printerms-agent" "$BIN_PATH"

# ADR-0132
hand_over_install_token() {
  _token_tmp=$(mktemp "$RUNTIME_DATA_DIR/.install-token.XXXXXX")
  printf '%s\n' "$INSTALL_TOKEN" > "$_token_tmp"
  chmod 600 "$_token_tmp"
  case "$GOOS" in
    linux) chown "$SERVICE_USER":"$SERVICE_USER" "$_token_tmp" ;;
    darwin) chown _printerms:_printerms "$_token_tmp" ;;
  esac
  mv -f "$_token_tmp" "$RUNTIME_DATA_DIR/install-token"
}

if [ -n "$INSTALL_TOKEN" ] && [ ! -s "$RUNTIME_DATA_DIR/device_token" ]; then
  log "$(installer_message using_the_install_link)"
  hand_over_install_token
fi

if [ ! -f "$CONFIG_PATH" ]; then
  log "$(installer_message writing_s "$CONFIG_PATH")"
  case "$UPDATE_MODE" in
    automatic) log "$(installer_message update_mode_automatic)" ;;
    approval) log "$(installer_message update_mode_approval)" ;;
    managed) log "$(installer_message update_mode_managed)" ;;
  esac
  cat > "$CONFIG_PATH" <<EOF
{
  "server_url": "$SERVER_URL",
  "enrollment_code": "$ENROLL_CODE",
  "installation_ticket": "$INSTALL_TICKET",
  "data_dir": "$DATA_DIR",$CIDRS_CONFIG_LINE
  "updates": { "mode": "$UPDATE_MODE" },
  "snmp": { "communities": ["public"], "timeout_seconds": 2, "retries": 1 },
  "discovery": { "concurrency": 64, "max_hosts": 8192 }
}
EOF
  chmod 640 "$CONFIG_PATH"
else
  if [ ! -s "$RUNTIME_DATA_DIR/device_token" ] && [ -n "$INSTALL_TICKET" ]; then
    log "$(installer_message refreshing_the_unfinished_installation_with_the_new_invitation_ticket)"
    _config_tmp="${CONFIG_PATH}.invite.$$"
    if grep -q '"installation_ticket"' "$CONFIG_PATH"; then
      sed "s|\"installation_ticket\"[[:space:]]*:[[:space:]]*\"[^\"]*\"|\"installation_ticket\": \"$INSTALL_TICKET\"|" "$CONFIG_PATH" > "$_config_tmp"
    else
      sed "/\"enrollment_code\"/a\\
  \"installation_ticket\": \"$INSTALL_TICKET\"," "$CONFIG_PATH" > "$_config_tmp"
    fi
    cat "$_config_tmp" > "$CONFIG_PATH"
    rm -f "$_config_tmp"
  else
    log "$(installer_message existing_config_kept_upgrade_edit_s_to_change_settings "$CONFIG_PATH")"
  fi
  if [ -n "$CIDRS_JSON" ]; then
    log "$(installer_message existing_ranges)"
  fi
  if [ -n "$UPDATE_MODE_CHOICE" ]; then
    log "$(installer_message existing_update_mode "$CONFIG_PATH")"
  fi
fi

step PMS-S018
if [ "$GOOS" = linux ]; then
  chown root:"$SERVICE_USER" "$CONFIG_DIR" "$CONFIG_PATH"
  chmod 640 "$CONFIG_PATH"
  if [ ! -s "$RUNTIME_DATA_DIR/device_token" ] && [ -n "$INSTALL_TICKET" ]; then
    log "$(installer_message waiting_for_approval_from_a_trusted_printerms_session)"
    ACTIVATION_IN_PROGRESS=1
    runuser -u "$SERVICE_USER" -- env PRINTERMS_LANGUAGE="$PRINTERMS_LANGUAGE" "$BIN_PATH" --config "$CONFIG_PATH" --activate ||
      die "$(installer_message agent_activation_failed)"
    ACTIVATION_IN_PROGRESS=0
  fi
  log "$(installer_message installing_systemd_service)"
  cat > "$UNIT_PATH" <<EOF
[Unit]
Description=PrinterMS Data Collection Agent
Documentation=https://printerms.com/docs/agent
After=network-online.target
Wants=network-online.target

[Service]
Environment=PRINTERMS_LANGUAGE=$PRINTERMS_LANGUAGE
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
UMask=0077
ExecStart=$BIN_PATH --config $CONFIG_PATH
Restart=always
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
RuntimeDirectory=printerms-agent
RuntimeDirectoryMode=0700
ReadWritePaths=$RUNTIME_DATA_DIR

[Install]
WantedBy=multi-user.target
EOF
  cat > "$HELPER_UNIT_PATH" <<EOF
[Unit]
Description=PrinterMS agent privileged decommission helper
Documentation=https://printerms.com/docs/agent
After=printerms-agent.service
Conflicts=printerms-agent-update.service

[Service]
Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=$BIN_PATH --config $CONFIG_PATH --privileged-decommission-helper
TimeoutStartSec=90
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
ProtectSystem=false
EOF
  cat > "$HELPER_PATH_UNIT" <<EOF
[Unit]
Description=Watch for a PrinterMS agent decommission request
Documentation=https://printerms.com/docs/agent

[Path]
PathExists=/run/printerms-agent/decommission.request
Unit=printerms-agent-decommission.service

[Install]
WantedBy=multi-user.target
EOF
  cat > "$UPDATE_HELPER_UNIT_PATH" <<EOF
[Unit]
Description=PrinterMS agent privileged signed-update helper
Documentation=https://printerms.com/docs/agent
After=printerms-agent.service
Conflicts=printerms-agent-decommission.service

[Service]
Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=$BIN_PATH --config $CONFIG_PATH --privileged-update-helper
TimeoutStartSec=420
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
ProtectSystem=strict
ReadWritePaths=-/run/printerms-agent -$RUNTIME_DATA_DIR -/var/lib/printerms-agent-update
ReadWritePaths=-${BIN_PATH%/*}
EOF
  cat > "$UPDATE_HELPER_PATH_UNIT" <<EOF
[Unit]
Description=Watch for a PrinterMS signed agent update request
Documentation=https://printerms.com/docs/agent

[Path]
PathExists=/run/printerms-agent/update.request
Unit=printerms-agent-update.service

[Install]
WantedBy=multi-user.target
EOF
  mkdir -p /var/lib/printerms-agent-update
  chown root:root /var/lib/printerms-agent-update
  chmod 700 /var/lib/printerms-agent-update
  chmod 644 "$UNIT_PATH" "$HELPER_UNIT_PATH" "$HELPER_PATH_UNIT" "$UPDATE_HELPER_UNIT_PATH" "$UPDATE_HELPER_PATH_UNIT"
  systemctl daemon-reload
  systemctl enable --now printerms-agent-decommission.path
  systemctl enable --now printerms-agent-update.path
  systemctl enable --now "$SERVICE_NAME"
  log "$(installer_message done_status_systemctl_status_s "$SERVICE_NAME")"
  show_activation_code runuser -u "$SERVICE_USER" --
  report_unjoined_install_link
else
  set_config_data_dir "$CONFIG_PATH" "$DATA_DIR"
  chown root:_printerms "$CONFIG_DIR" "$CONFIG_PATH"
  chmod 750 "$CONFIG_DIR"
  chmod 640 "$CONFIG_PATH"
  if [ ! -s "$RUNTIME_DATA_DIR/device_token" ] && [ -n "$INSTALL_TICKET" ]; then
    log "$(installer_message waiting_for_approval_from_a_trusted_printerms_session)"
    ACTIVATION_IN_PROGRESS=1
    sudo -u _printerms env PRINTERMS_LANGUAGE="$PRINTERMS_LANGUAGE" "$BIN_PATH" --config "$CONFIG_PATH" --activate ||
      die "$(installer_message agent_activation_failed)"
    ACTIVATION_IN_PROGRESS=0
  fi
  log "$(installer_message installing_launchd_daemon)"
  mkdir -p "$DARWIN_UPDATE_ROOT"
  chown root:wheel "$DARWIN_UPDATE_ROOT"
  chmod 700 "$DARWIN_UPDATE_ROOT"
  install -d -o _printerms -g _printerms -m 700 "$DARWIN_RUNTIME_DIR"
  rm -f "$DARWIN_RUNTIME_DIR/decommission.request" "$DARWIN_RUNTIME_DIR/decommission.commit.pending" \
    "$DARWIN_RUNTIME_DIR/decommission.commit" "$DARWIN_RUNTIME_DIR/decommission.accepted"
  # ADR-0132
  cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.printerms.agent</string>
  <key>UserName</key><string>$DARWIN_SERVICE_USER</string>
  <key>GroupName</key><string>$DARWIN_SERVICE_USER</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BIN_PATH</string>
    <string>--config</string>
    <string>$CONFIG_PATH</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>PRINTERMS_LANGUAGE</key><string>$PRINTERMS_LANGUAGE</string></dict>
  <key>Umask</key><integer>63</integer>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <!-- Separate file: the agent's own rotating logger owns agent.log, and rotation would fight a
       launchd redirect into the same file. This one only catches panics/stderr. -->
  <key>StandardErrorPath</key><string>$DATA_DIR/agent.stderr.log</string>
</dict>
</plist>
EOF
  # ADR-0132
  cat > "$UPDATE_PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.printerms.agent.update</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BIN_PATH</string>
    <string>--config</string>
    <string>$CONFIG_PATH</string>
    <string>--privileged-update-helper</string>
  </array>
  <key>WatchPaths</key>
  <array><string>$RUNTIME_DATA_DIR/update.request</string></array>
  <key>ProcessType</key><string>Background</string>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardErrorPath</key><string>$DARWIN_UPDATE_ROOT/update-helper.stderr.log</string>
</dict>
</plist>
EOF
  # ADR-0132
  cat > "$DECOMMISSION_PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.printerms.agent.decommission</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BIN_PATH</string>
    <string>--config</string>
    <string>$CONFIG_PATH</string>
    <string>--privileged-decommission-helper</string>
  </array>
  <key>WatchPaths</key>
  <array><string>$DARWIN_RUNTIME_DIR/decommission.request</string></array>
  <key>ProcessType</key><string>Background</string>
  <key>ThrottleInterval</key><integer>1</integer>
  <key>StandardErrorPath</key><string>$DARWIN_UPDATE_ROOT/decommission-helper.stderr.log</string>
</dict>
</plist>
EOF
  chmod 644 "$PLIST_PATH" "$UPDATE_PLIST_PATH" "$DECOMMISSION_PLIST_PATH"
  launchctl bootout system/com.printerms.agent.update 2>/dev/null || true
  launchctl bootout system/com.printerms.agent.decommission 2>/dev/null || true
  launchctl bootstrap system "$UPDATE_PLIST_PATH"
  launchctl bootstrap system "$DECOMMISSION_PLIST_PATH"
  launchctl bootstrap system "$PLIST_PATH" 2>/dev/null || launchctl load "$PLIST_PATH"
  log "$(installer_message done_the_agent_is_running_as_com_printerms_agent)"
  show_activation_code sudo -u _printerms --
  report_unjoined_install_link
fi
