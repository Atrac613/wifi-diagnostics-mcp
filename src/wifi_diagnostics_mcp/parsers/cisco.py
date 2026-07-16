from __future__ import annotations

import re

from ..models import EventType, ParseOutcome, ParseStatus, RawSyslogRecord, Severity, Vendor
from .base import BaseParser, normalize_mac


class CiscoParser(BaseParser):
    vendor_name = Vendor.CISCO.value
    parser_version = "cisco-regex-1.14"

    _assoc = re.compile(
        r'AP "(?P<ap_name>[^"]+)".*?Interface (?P<radio>[A-Za-z0-9/]+), '
        r"Station (?P<client_mac>(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2}) "
        r'Associated.*?SSID "(?P<ssid>[^"]+)"'
    )
    _mobility_express_assoc = re.compile(
        r"AP:(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%DOT11-6-ASSOC:\s+Interface\s+(?P<radio>\S+),\s+Station\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"\b(?:Associated|Reassociated)\b"
        r"(?:\s+KEY_MGMT\[(?P<key_mgmt>[^\]]+)\])?"
    )
    _disassoc = re.compile(
        r'AP "(?P<ap_name>[^"]+)".*?Station (?P<client_mac>(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2}) '
        r'Disassociated reason (?P<reason>\S+).*?SSID "(?P<ssid>[^"]+)"'
    )
    _mobility_express_disassoc = re.compile(
        r"AP:(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%DOT11-6-DISASSOC:\s+Interface\s+(?P<radio>\S+),\s+Deauthenticating Station\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
        r"(?:\s+(?P<reason>.+))?$"
    )
    _deauth = re.compile(
        r'AP "(?P<ap_name>[^"]+)".*?Station (?P<client_mac>(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2}) '
        r"Deauthenticated reason (?P<reason>\S+).*?SSID \"(?P<ssid>[^\"]+)\""
    )
    _auth_failure = re.compile(
        r'Station (?P<client_mac>(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2}).*?AP "(?P<ap_name>[^"]+)".*?'
        r'SSID "(?P<ssid>[^"]+)".*?authentication failed reason (?P<reason>\S+)'
    )
    _mobility_express_auth_failure = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%DOT1X-4-MAX_EAPOL_KEY_RETRANS:.*?client\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _mobility_express_invalid_replay_ctr = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%DOT1X-3-INVALID_REPLAY_CTR:.*?client\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _log_q_ind_invalid_replay_ctr = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%LOG-3-Q_IND:.*?Invalid replay counter from client\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _mobility_express_dot1x_auth_failure = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>DOT1X-4-MAX_EAP_RETRIES|DOT1X-3-INVALID_WPA_KEY_STATE|"
        r"DOT1X-3-WPA_SEND_STATE_ERR|DOT1X-3-PSK_CONFIG_ERR|"
        r"APF-3-PREAUTH_FAILURE|DOT11-4-CCMP_REPLAY):.*?(?:client|Client)\s*"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _dot11_flush_deauth = re.compile(
        r"AP:(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%DOT11-4-FLUSH_DEAUTH:\s+Consecutive tx fail\s+\d+\+:\s+deauth\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})"
    )
    _mobile_excluded = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%APF-6-MOBILE_EXCLUDED:.*?Excluded the mobile\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
        r"(?:\s+Reason:\s+\"(?P<reason>[^\"]+)\")?"
    )
    _identity_theft_ip_registration_failed = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%APF-4-REGISTER_IPADD_ON_MSCB_FAILED:.*?Identity theft alert.*?address:\s*"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _capwap_dtls_closed = re.compile(
        r"(?:Cisco-|AP:)(?P<controller_ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%CAPWAP-3-DTLS_CLOSED_ERR:.*?"
        r"(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
        r":\s+DTLS connection closed.*?(?P<reason>Echo Timer Expiry|AP Message Timeout)"
    )
    _capwap_dtls_normal_termination = re.compile(
        r"(?:Cisco-|AP:)(?P<controller_ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%CAPWAP-3-DTLS_CLOSED_ERR:.*?"
        r"(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
        r":\s+DTLS connection closed.*?Normal Termination"
    )
    _lwapp_ap_deleted = re.compile(
        r"(?:Cisco-|AP:)(?P<controller_ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%LWAPP-3-AP_DEL:.*?"
        r"(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
        r":\s+Entry deleted for AP:.*?reason\s+:\s+(?P<reason>Echo Timer Expiry)"
    )
    _radio_reset = re.compile(
        r"AP:(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%DOT11-5-EXPECTED_RADIO_RESET:\s+Restarting Radio interface\s+"
        r"(?P<radio>\S+)\s+due to the reason code\s+(?P<reason>\d+)"
    )
    _radio_link_updown = re.compile(
        r"AP:(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>LINK-6-UPDOWN|LINEPROTO-5-UPDOWN):\s+"
        r"(?:Line protocol on Interface|Interface)\s+(?P<radio>\S+),\s+changed state to\s+(?P<state>up|down)"
    )
    _radio_link_changed = re.compile(
        r"AP:(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%LINK-5-CHANGED:\s+Interface\s+(?P<radio>\S+),\s+changed state to\s+(?P<state>\S+)"
    )
    _capwap_joined_controller = re.compile(
        r"AP:(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%CAPWAP-5-JOINEDCONTROLLER:\s+AP has joined controller\s+\S+"
    )
    _capwap_state_changed = re.compile(
        r"AP:(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%LWAPP-5-CHANGED:\s+CAPWAP changed state to\s+(?P<state>UP|DOWN)"
    )
    _dfs_scan = re.compile(
        r"AP:(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%DOT11-6-DFS_SCAN_(?P<state>START|COMPLETE):.*?frequency\s+"
        r"(?P<frequency>\d+)\s+MHz"
    )
    _cleanair_state = re.compile(
        r"AP:(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%CLEANAIR-6-STATE:\s+Slot\s+(?P<slot>\d+)\s+(?P<state>enabled|down)"
    )
    _osapi_noise = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>OSAPI-[0-9]-[A-Z0-9_]+):"
    )
    _radius_override_disabled = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>APF-6-RADIUS_OVERRIDE_DISABLED):"
    )
    _log_q_ind_radius_override_disabled = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%LOG-6-Q_IND:.*?Radius overrides disabled, ignoring source\s+\d+"
    )
    _use_default_cipher_suite = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>APF-6-USE_DEFAULT_CIPHER_SUITE):.*?mobile\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _log_q_ind_default_cipher = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%LOG-6-Q_IND:.*?Using default settings for Group Management Cipher Suite for mobile\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _assocreq_proc_failed = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%APF-4-ASSOCREQ_PROC_FAILED:.*?association request from\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})\.\s+"
        r"WLAN:(?P<wlan_id>\d+),\s+SSID:(?P<ssid>[^.]+)\.\s+"
        r"(?P<reason>.*?)(?:\.\[\.\.\.|\.?$)"
    )
    _assoc_req_failed_radio_disabled = re.compile(
        r"(?:Cisco-|AP:)(?P<controller_ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%APF-3-ASSOC_REQ_FAILED:.*?assoc request from mobile\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})\s+"
        r"Since\s+(?P<radio>[A-Za-z0-9]+(?:\s+\d+)?)\s+is not Enabled for AP:(?P<target_ap_name>\S+)\s+"
        r"MAC:(?P<target_ap_mac>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})"
    )
    _mobile_station_not_found = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%APF-4-MOBILESTATION_NOT_FOUND:.*?Could not find the mobile\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
        r"\s+in internal database"
    )
    _safec_error = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%SAFEC-3-SAFEC_ERROR:.*?DATA INCONSISTENCY:\s+\(\d+\)\s+"
        r"(?P<operation>[A-Za-z0-9_]+):\s+(?P<detail>.+)$"
    )
    _wme_addts_issue = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>APF-6-PROCESS_WME_ADDTS_REQ_FAILED|APF-6-NULL_DATA_IN_ADDTS_REQ):.*?"
        r"(?:STA\.STA:|STA\s+)"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _client_state_issue = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>APF-4-RCV_INVALID_ACTION_CODE|DOT1X-3-CLIENT_NOT_FOUND):.*?"
        r"(?:mobile station|client)\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _client_action_issue = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>APF-4-PROC_ACTION_FAILED|APF-4-INVALID_ACTION_CATEGORY|"
        r"LOG-4-Q_IND):.*?Could not process 802\.11 Action\..*?"
        r"(?:from client\.\s+|from mobile station\.\s+)Mobile:"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _lwapp_replay_error = re.compile(
        r"(?:Cisco-|AP:)(?P<controller_ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%LWAPP-3-REPLAY_ERR:.*?replay error on slot\s+(?P<slot>\d+),.*?from AP\s+"
        r"(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _apf_username_lifecycle = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>APF-6-USER_NAME_CREATED|APF-6-USER_NAME_DELETED):.*?"
        r"(?:created for|deleted for) mobile\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _apf_username_delete_failed = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%APF-6-USER_DEL_FAILED:.*?Unable to delete username.*?for mobile\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _sntp_receive_issue = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>SNTP-7-SELECT_FAILED|SNTP-7-RECV_TIME_OUT|"
        r"SNTP-7-TOO_MANY_BAD_PKTS|SNTP-7-NO_ACCEPTABLE_PKTS):"
    )
    _arp_map_delete_failed = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%DTL-4-ARPMAP_DEL_FAILED:.*?"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})\s+"
        r"(?P<client_ip>(?:\d{1,3}\.){3}\d{1,3})\s+Unable to delete ARP mapping"
    )
    _aid_stale_station = re.compile(
        r"(?:Cisco-|AP:)(?P<controller_ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%APF-6-AID_STALE_STA:.*?Found invalid client:\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})\s+"
        r"on AP:\s+(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _rrm_missing_ap = re.compile(
        r"(?:Cisco-|AP:)(?P<controller_ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>LOG-3-Q_IND|RRM-3-RRM_LOGMSG):.*?Unable to find AP\s+"
        r"(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _rrm_missing_client = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%RRM-3-RRM_LOGMSG:.*?Client not found:\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _ap_db_entry_missing = re.compile(
        r"(?:Cisco-|AP:)(?P<controller_ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>LWAPP-4-AP_DB_ERR1|LOG-4-Q_IND):.*?unable to find AP\s+"
        r"(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})\s+"
        r"entry in the database"
    )
    _target_ap_control_plane_issue = re.compile(
        r"(?:Cisco-|AP:)(?P<controller_ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>CAPWAP-3-MAX_RETRANSMISSIONS_REACHED|"
        r"LWAPP-3-VENDOR_PLD_VALIDATE_ERR|LWAPP-3-WLAN_ERR2):.*?AP(?:\(|\s+)"
        r"(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
    )
    _log_q_ind_assocreq = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%LOG-[46]-Q_IND:.*?association request from\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})\.\s+"
        r"WLAN:(?P<wlan_id>\d+),\s+SSID:(?P<ssid>[^.]+)\.\s+"
        r"(?P<reason>.*?)(?:\.\[\.\.\.|\.?$)"
    )
    _aaa_auth_admin_user = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>AAA-5-AAA_AUTH_ADMIN_USER):"
    )
    _mm_member_sanity_zero_node = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>MM-6-MEMBER_CFGSANITY_ZERONODE):.*?no further action needed"
    )
    _controller_startup_noise = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>SOCKET_TASK-6-STARTING|DC-6-DC_INIT_INFO|AAA-6-FUNC_RUNNING|"
        r"AAA-6-DB_ADD_USER|AAA-6-CREATE_AVL_TREE|CCX-6-MSGTAG[0-9]+|"
        r"SSHPM-6-CERT_COMP_MODE_INFO|SNTP-7-SET_HW_TIME|SYSTEM-6-MBUF_ALREADY_FREE|"
        r"APF-4-DOT1P_TAGS|APF-6-SUP_MOBILE_CLIENTS|APF-6-AIRSPC_WARP_KCID|"
        r"APF-6-WARP_ENABLE|DTLS-5-ESTABLISHED_TO_PEER|"
        r"CAPWAP-5-DTLSREQSEND|CAPWAP-5-DTLSREQSUCC|CAPWAP-5-SENDJOIN|"
        r"HREAP-3-HREAP_XML_FILE_SIZE|NMSP-6-NMSP_CONNECTION_START|"
        r"NMSP-6-SOCK_BIND_SUCC|SYS-6-LOGGINGHOST_STARTSTOP):"
    )
    _event_capture_written_noise = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>EVT-4-WRN):\s+Write of flash:/event\.capwap done"
    )
    _lwapp_clientevent_noise = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>LWAPP-4-CLIENTEVENTLOG):\s*"
        r"(?:OfficeExtend Localssid saved in AP flash)?\s*$"
    )
    _dtls_close_notify_noise = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>DTLS-5-SEND_ALERT):.*?Close notify Alert"
    )
    _lwapp_client_mode = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%LWAPP-3-CLIENTERRORLOG:\s+Switching to\s+(?P<mode>Standalone|Connected) mode"
    )
    _control_plane_issue = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%(?P<mnemonic>LWAPP-3-WLAN_ERR2|CAPWAP-4-INVALID_STATE_EVENT|"
        r"MM-6-INET_MEMBER_ADD_FAILED|CNFGR-3-INV_COMP_ID|"
        r"LWAPP-3-MAX_LRAD_CNT_UPDATED|APF-3-INVALID_MCAST_MODE_ADDR|"
        r"LWAPP-3-MSG_SEND_ERR):"
    )
    _dot1x_11r_forced_auth = re.compile(
        r"(?:Cisco-|AP:)(?P<ap_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}).*?"
        r"%DOT1X-6-11R_FORCED_AUTH:.*?FT Auth successful\.\s+Moving client\s+"
        r"(?P<client_mac>(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2})"
        r"\s+to forced auth state"
    )
    _auth_success = re.compile(
        r'Station (?P<client_mac>(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2}).*?AP "(?P<ap_name>[^"]+)".*?'
        r'SSID "(?P<ssid>[^"]+)".*?authenticated'
    )
    _roam_failure = re.compile(
        r'Client (?P<client_mac>(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2}) roam failed from '
        r'AP "(?P<source_ap>[^"]+)" to AP "(?P<target_ap>[^"]+)".*?SSID "(?P<ssid>[^"]+)"'
    )
    _roam_success = re.compile(
        r'Client (?P<client_mac>(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2}) roamed successfully to '
        r'AP "(?P<target_ap>[^"]+)".*?SSID "(?P<ssid>[^"]+)"'
    )
    _poor_rssi = re.compile(
        r'AP "(?P<ap_name>[^"]+)".*?client (?P<client_mac>(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2}) '
        r"RSSI (?P<rssi>-?\d+).*?SSID \"(?P<ssid>[^\"]+)\""
    )
    _interference = re.compile(
        r'AP "(?P<ap_name>[^"]+)".*?(?:slot|radio) (?P<radio>\S+).*?channel (?P<channel>\d+)'
    )
    _ap_down = re.compile(r'AP "(?P<ap_name>[^"]+)".*?\b(?:is down|state down)\b')
    _ap_up = re.compile(r'AP "(?P<ap_name>[^"]+)".*?\b(?:joined controller|is up|state up)\b')
    _dfs = re.compile(r'AP "(?P<ap_name>[^"]+)".*?slot (?P<radio>\S+).*?channel (?P<channel>\d+)')
    _dhcp_issue = re.compile(
        r'Client (?P<client_mac>(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2}).*?SSID "(?P<ssid>[^"]+)".*?'
        r'AP "(?P<ap_name>[^"]+)".*?(?:DHCP failure|DHCP timeout|failed DHCP)'
    )
    _dns_issue = re.compile(
        r'Client (?P<client_mac>(?:[0-9A-Fa-f]{2}[:.-]){5}[0-9A-Fa-f]{2}).*?AP "(?P<ap_name>[^"]+)".*?'
        r'SSID "(?P<ssid>[^"]+)".*?(?:DNS timeout|DNS failure|DNS issue)'
    )

    def parse(self, record: RawSyslogRecord) -> ParseOutcome:
        text = record.raw_message
        for pattern, builder in (
            (self._assoc, self._build_assoc),
            (self._mobility_express_assoc, self._build_mobility_express_assoc),
            (self._disassoc, self._build_disassoc),
            (self._mobility_express_disassoc, self._build_mobility_express_disassoc),
            (self._deauth, self._build_deauth),
            (self._auth_failure, self._build_auth_failure),
            (self._mobility_express_auth_failure, self._build_mobility_express_auth_failure),
            (self._mobility_express_invalid_replay_ctr, self._build_mobility_express_invalid_replay_ctr),
            (self._log_q_ind_invalid_replay_ctr, self._build_mobility_express_invalid_replay_ctr),
            (self._mobility_express_dot1x_auth_failure, self._build_mobility_express_dot1x_auth_failure),
            (self._dot11_flush_deauth, self._build_dot11_flush_deauth),
            (self._mobile_excluded, self._build_mobile_excluded),
            (
                self._identity_theft_ip_registration_failed,
                self._build_identity_theft_ip_registration_failed,
            ),
            (self._capwap_dtls_closed, self._build_capwap_dtls_closed),
            (self._capwap_dtls_normal_termination, self._build_capwap_dtls_normal_termination),
            (self._lwapp_ap_deleted, self._build_lwapp_ap_deleted),
            (self._radio_reset, self._build_radio_reset),
            (self._radio_link_updown, self._build_radio_link_updown),
            (self._radio_link_changed, self._build_radio_link_changed),
            (self._capwap_joined_controller, self._build_capwap_joined_controller),
            (self._capwap_state_changed, self._build_capwap_state_changed),
            (self._dfs_scan, self._build_dfs_scan),
            (self._cleanair_state, self._build_cleanair_state),
            (self._osapi_noise, self._build_osapi_noise),
            (self._radius_override_disabled, self._build_radius_override_disabled),
            (
                self._log_q_ind_radius_override_disabled,
                self._build_log_q_ind_radius_override_disabled,
            ),
            (self._use_default_cipher_suite, self._build_use_default_cipher_suite),
            (self._log_q_ind_default_cipher, self._build_log_q_ind_default_cipher),
            (self._assocreq_proc_failed, self._build_assocreq_proc_failed),
            (self._assoc_req_failed_radio_disabled, self._build_assoc_req_failed_radio_disabled),
            (self._mobile_station_not_found, self._build_mobile_station_not_found),
            (self._safec_error, self._build_safec_error),
            (self._wme_addts_issue, self._build_wme_addts_issue),
            (self._client_state_issue, self._build_client_state_issue),
            (self._client_action_issue, self._build_client_action_issue),
            (self._lwapp_replay_error, self._build_lwapp_replay_error),
            (self._apf_username_lifecycle, self._build_apf_username_lifecycle),
            (self._apf_username_delete_failed, self._build_apf_username_delete_failed),
            (self._sntp_receive_issue, self._build_sntp_receive_issue),
            (self._arp_map_delete_failed, self._build_arp_map_delete_failed),
            (self._aid_stale_station, self._build_aid_stale_station),
            (self._rrm_missing_ap, self._build_rrm_missing_ap),
            (self._rrm_missing_client, self._build_rrm_missing_client),
            (self._ap_db_entry_missing, self._build_ap_db_entry_missing),
            (self._target_ap_control_plane_issue, self._build_target_ap_control_plane_issue),
            (self._log_q_ind_assocreq, self._build_log_q_ind_assocreq),
            (self._aaa_auth_admin_user, self._build_aaa_auth_admin_user),
            (self._mm_member_sanity_zero_node, self._build_mm_member_sanity_zero_node),
            (self._controller_startup_noise, self._build_controller_startup_noise),
            (self._event_capture_written_noise, self._build_controller_message_noise),
            (self._lwapp_clientevent_noise, self._build_controller_message_noise),
            (self._dtls_close_notify_noise, self._build_controller_message_noise),
            (self._lwapp_client_mode, self._build_lwapp_client_mode),
            (self._control_plane_issue, self._build_control_plane_issue),
            (self._dot1x_11r_forced_auth, self._build_dot1x_11r_forced_auth),
            (self._auth_success, self._build_auth_success),
            (self._roam_failure, self._build_roam_failure),
            (self._roam_success, self._build_roam_success),
            (self._dhcp_issue, self._build_dhcp_issue),
            (self._dns_issue, self._build_dns_issue),
            (self._poor_rssi, self._build_poor_rssi),
            (self._interference, self._build_interference),
            (self._ap_down, self._build_ap_down),
            (self._ap_up, self._build_ap_up),
            (self._dfs, self._build_dfs),
        ):
            match = pattern.search(text)
            if match:
                built = builder(record, match)
                if isinstance(built, ParseOutcome):
                    return built
                return ParseOutcome(status=ParseStatus.PARSED, event=built)
        return self.build_unknown_event(record, vendor=self.vendor_name)

    def _build_assoc(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.CLIENT_ASSOCIATED,
            ap_name=match.group("ap_name"),
            client_mac=match.group("client_mac"),
            ssid=match.group("ssid"),
            radio=match.group("radio"),
            severity=Severity.INFO,
        )

    def _build_disassoc(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.CLIENT_DISASSOCIATED,
            ap_name=match.group("ap_name"),
            client_mac=match.group("client_mac"),
            ssid=match.group("ssid"),
            reason_code=match.group("reason"),
            severity=Severity.WARNING,
        )

    def _build_mobility_express_assoc(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        key_mgmt = match.group("key_mgmt")
        return self.make_event(
            record,
            event_type=EventType.CLIENT_ASSOCIATED,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            radio=match.group("radio"),
            severity=Severity.INFO,
            reason_code=f"key_mgmt:{key_mgmt}" if key_mgmt else None,
        )

    def _build_mobility_express_disassoc(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        raw_reason = match.group("reason")
        reason = self._slug_reason(raw_reason)
        event_type = EventType.CLIENT_DEAUTHENTICATED
        if reason == "sending_station_has_left_the_bss":
            event_type = EventType.CLIENT_DISASSOCIATED
        elif reason is None:
            reason = "deauthenticating_station"
        return self.make_event(
            record,
            event_type=event_type,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            radio=match.group("radio"),
            severity=Severity.WARNING,
            reason_code=reason,
        )

    def _build_deauth(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.CLIENT_DEAUTHENTICATED,
            ap_name=match.group("ap_name"),
            client_mac=match.group("client_mac"),
            ssid=match.group("ssid"),
            reason_code=match.group("reason"),
            severity=Severity.WARNING,
        )

    def _build_auth_failure(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.AUTH_FAILURE,
            ap_name=match.group("ap_name"),
            client_mac=match.group("client_mac"),
            ssid=match.group("ssid"),
            reason_code=match.group("reason"),
            severity=Severity.ERROR,
        )

    def _build_mobility_express_auth_failure(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        return self.make_event(
            record,
            event_type=EventType.AUTH_FAILURE,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            reason_code="max_eapol_key_retrans",
            severity=Severity.ERROR,
        )

    def _build_mobility_express_invalid_replay_ctr(
        self,
        record: RawSyslogRecord,
        match: re.Match[str],
    ):
        ap_mac = normalize_mac(match.group("ap_mac"))
        return self.make_event(
            record,
            event_type=EventType.AUTH_FAILURE,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            reason_code="invalid_replay_counter",
            severity=Severity.ERROR,
        )

    def _build_mobility_express_dot1x_auth_failure(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        reason_by_mnemonic = {
            "DOT1X-4-MAX_EAP_RETRIES": "max_eap_retries",
            "DOT1X-3-INVALID_WPA_KEY_STATE": "invalid_wpa_key_state",
            "DOT1X-3-WPA_SEND_STATE_ERR": "invalid_wpa_send_state",
            "DOT1X-3-PSK_CONFIG_ERR": "incorrect_psk",
            "APF-3-PREAUTH_FAILURE": "preauth_failure",
            "DOT11-4-CCMP_REPLAY": "ccmp_replay",
        }
        reason_code = reason_by_mnemonic[match.group("mnemonic")]
        return self.make_event(
            record,
            event_type=EventType.AUTH_FAILURE,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            reason_code=reason_code,
            severity=Severity.ERROR,
        )

    def _build_dot11_flush_deauth(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        return self.make_event(
            record,
            event_type=EventType.CLIENT_DEAUTHENTICATED,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            severity=Severity.WARNING,
            reason_code="consecutive_tx_fail_500_plus",
        )

    def _build_mobile_excluded(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        reason = self._slug_reason(match.group("reason"))
        reason_code = "mobile_excluded"
        if reason:
            reason_code = f"{reason_code}:{reason}"
        return self.make_event(
            record,
            event_type=EventType.AUTH_FAILURE,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            reason_code=reason_code,
            severity=Severity.ERROR,
        )

    def _build_identity_theft_ip_registration_failed(
        self,
        record: RawSyslogRecord,
        match: re.Match[str],
    ):
        ap_mac = normalize_mac(match.group("ap_mac"))
        return self.make_event(
            record,
            event_type=EventType.AUTH_FAILURE,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            reason_code="identity_theft_ip_registration_failed",
            severity=Severity.ERROR,
        )

    def _build_capwap_dtls_closed(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_ap_deleted_or_closed(
            record,
            match,
            reason_prefix="capwap_dtls_closed",
        )

    def _build_capwap_dtls_normal_termination(
        self,
        record: RawSyslogRecord,
        match: re.Match[str],
    ) -> ParseOutcome:
        return self._build_noise_unknown(
            record,
            match.group("ap_mac"),
            "CAPWAP-3-DTLS_CLOSED_ERR",
            reason_code="noise:capwap_dtls_normal_termination",
        )

    def _build_lwapp_ap_deleted(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_ap_deleted_or_closed(
            record,
            match,
            reason_prefix="lwapp_ap_deleted",
        )

    def _build_ap_deleted_or_closed(
        self,
        record: RawSyslogRecord,
        match: re.Match[str],
        *,
        reason_prefix: str,
    ):
        ap_mac = normalize_mac(match.group("ap_mac")) or normalize_mac(match.group("controller_ap_mac"))
        reason = self._slug_reason(match.group("reason"))
        reason_code = f"{reason_prefix}:{reason}" if reason else reason_prefix
        return self.make_event(
            record,
            event_type=EventType.AP_DOWN,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            reason_code=reason_code,
            severity=Severity.CRITICAL,
        )

    def _build_radio_reset(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        return self.make_event(
            record,
            event_type=EventType.AP_DOWN,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            radio=match.group("radio"),
            reason_code=f"radio_reset:{match.group('reason')}",
            severity=Severity.WARNING,
        )

    def _build_radio_link_updown(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        state = match.group("state").lower()
        return self.make_event(
            record,
            event_type=EventType.AP_UP if state == "up" else EventType.AP_DOWN,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            radio=match.group("radio"),
            reason_code=f"radio_state:{state}",
            severity=Severity.INFO if state == "up" else Severity.WARNING,
        )

    def _build_radio_link_changed(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        state = self._slug_reason(match.group("state")) or "changed"
        event_type = EventType.AP_UP if state == "up" else EventType.AP_DOWN
        severity = Severity.INFO if state == "up" else Severity.WARNING
        return self.make_event(
            record,
            event_type=event_type,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            radio=match.group("radio"),
            reason_code=f"radio_state:{state}",
            severity=severity,
        )

    def _build_capwap_joined_controller(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        return self.make_event(
            record,
            event_type=EventType.AP_UP,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            severity=Severity.INFO,
            reason_code="capwap_joined_controller",
        )

    def _build_capwap_state_changed(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        state = match.group("state").lower()
        return self.make_event(
            record,
            event_type=EventType.AP_UP if state == "up" else EventType.AP_DOWN,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            severity=Severity.INFO if state == "up" else Severity.WARNING,
            reason_code=f"capwap_state:{state}",
        )

    def _build_dfs_scan(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        frequency = int(match.group("frequency"))
        channel = (frequency - 5000) // 5 if 5000 <= frequency <= 5900 else None
        state = match.group("state").lower()
        return self.make_event(
            record,
            event_type=EventType.RADAR_OR_DFS_EVENT,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            channel=channel,
            severity=Severity.INFO,
            reason_code=f"dfs_scan:{state}",
        )

    def _build_cleanair_state(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        ap_mac = normalize_mac(match.group("ap_mac"))
        slot = match.group("slot")
        state = match.group("state").lower()
        reason = f"cleanair_state_slot_{slot}_{state}"
        if state == "enabled":
            return ParseOutcome(
                status=ParseStatus.UNKNOWN_EVENT,
                event=self.make_event(
                    record,
                    event_type=EventType.UNKNOWN_WIFI_EVENT,
                    device_id=ap_mac or record.sender_ip,
                    ap_name=self._mobility_express_ap_name(record, ap_mac),
                    ap_mac=ap_mac,
                    radio=f"Slot{slot}",
                    severity=Severity.DEBUG,
                    reason_code=f"noise:{reason}",
                ),
            )
        return ParseOutcome(
            status=ParseStatus.UNKNOWN_EVENT,
            event=self.make_event(
                record,
                event_type=EventType.UNKNOWN_WIFI_EVENT,
                device_id=ap_mac or record.sender_ip,
                ap_name=self._mobility_express_ap_name(record, ap_mac),
                ap_mac=ap_mac,
                radio=f"Slot{slot}",
                severity=Severity.WARNING,
                reason_code=reason,
            ),
        )

    def _build_osapi_noise(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_noise_unknown(record, match.group("ap_mac"), match.group("mnemonic"))

    def _build_radius_override_disabled(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_noise_unknown(record, match.group("ap_mac"), match.group("mnemonic"))

    def _build_log_q_ind_radius_override_disabled(
        self,
        record: RawSyslogRecord,
        match: re.Match[str],
    ):
        return self._build_noise_unknown(
            record,
            match.group("ap_mac"),
            "APF-6-RADIUS_OVERRIDE_DISABLED",
        )

    def _build_use_default_cipher_suite(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_noise_unknown(
            record,
            match.group("ap_mac"),
            match.group("mnemonic"),
            client_mac=match.group("client_mac"),
        )

    def _build_log_q_ind_default_cipher(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_noise_unknown(
            record,
            match.group("ap_mac"),
            "APF-6-USE_DEFAULT_CIPHER_SUITE",
            client_mac=match.group("client_mac"),
        )

    def _build_noise_unknown(
        self,
        record: RawSyslogRecord,
        ap_mac_raw: str,
        mnemonic: str,
        *,
        client_mac: str | None = None,
        reason_code: str | None = None,
    ) -> ParseOutcome:
        ap_mac = normalize_mac(ap_mac_raw)
        mnemonic = self._slug_reason(mnemonic)
        return ParseOutcome(
            status=ParseStatus.UNKNOWN_EVENT,
            event=self.make_event(
                record,
                event_type=EventType.UNKNOWN_WIFI_EVENT,
                device_id=ap_mac or record.sender_ip,
                ap_name=self._mobility_express_ap_name(record, ap_mac),
                ap_mac=ap_mac,
                client_mac=client_mac,
                severity=Severity.DEBUG,
                reason_code=reason_code or (f"noise:{mnemonic}" if mnemonic else "noise:osapi"),
            ),
        )

    def _build_assocreq_proc_failed(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_assocreq_failure(record, match, reason_prefix="assocreq_proc_failed")

    def _build_assoc_req_failed_radio_disabled(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("target_ap_mac")) or normalize_mac(match.group("controller_ap_mac"))
        return self.make_event(
            record,
            event_type=EventType.AUTH_FAILURE,
            device_id=ap_mac or record.sender_ip,
            ap_name=match.group("target_ap_name"),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            radio=match.group("radio").replace(" ", ""),
            severity=Severity.ERROR,
            reason_code="assoc_req_failed:radio_not_enabled",
        )

    def _build_mobile_station_not_found(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        ap_mac = normalize_mac(match.group("ap_mac"))
        return ParseOutcome(
            status=ParseStatus.UNKNOWN_EVENT,
            event=self.make_event(
                record,
                event_type=EventType.UNKNOWN_WIFI_EVENT,
                device_id=ap_mac or record.sender_ip,
                ap_name=self._mobility_express_ap_name(record, ap_mac),
                ap_mac=ap_mac,
                client_mac=match.group("client_mac"),
                severity=Severity.INFO,
                reason_code="mobile_station_not_found",
            ),
        )

    def _build_safec_error(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        ap_mac = normalize_mac(match.group("ap_mac"))
        operation = self._slug_reason(match.group("operation")) or "safec"
        detail = self._slug_reason(match.group("detail"))
        reason_code = f"safec_error:{operation}"
        if detail:
            reason_code = f"{reason_code}_{detail}"
        return ParseOutcome(
            status=ParseStatus.UNKNOWN_EVENT,
            event=self.make_event(
                record,
                event_type=EventType.UNKNOWN_WIFI_EVENT,
                device_id=ap_mac or record.sender_ip,
                ap_name=self._mobility_express_ap_name(record, ap_mac),
                ap_mac=ap_mac,
                severity=Severity.WARNING,
                reason_code=reason_code,
            ),
        )

    def _build_wme_addts_issue(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        reason_by_mnemonic = {
            "APF-6-PROCESS_WME_ADDTS_REQ_FAILED": "wme:addts_request_parse_failed",
            "APF-6-NULL_DATA_IN_ADDTS_REQ": "wme:addts_request_null_data",
        }
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            reason_by_mnemonic[match.group("mnemonic")],
            client_mac=match.group("client_mac"),
            severity=Severity.INFO,
        )

    def _build_client_state_issue(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        reason_by_mnemonic = {
            "APF-4-RCV_INVALID_ACTION_CODE": "client_state:invalid_action_code",
            "DOT1X-3-CLIENT_NOT_FOUND": "client_state:dot1x_client_not_found",
        }
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            reason_by_mnemonic[match.group("mnemonic")],
            client_mac=match.group("client_mac"),
        )

    def _build_client_action_issue(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        message = record.raw_message
        if "invalid category field" in message:
            reason_code = "client_state:invalid_action_category"
        elif "while not associated" in message:
            reason_code = "client_state:action_frame_not_associated"
        else:
            reason_code = "client_state:action_frame_incorrect_ap"
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            reason_code,
            client_mac=match.group("client_mac"),
        )

    def _build_lwapp_replay_error(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            "control_plane:lwapp_replay_error",
            radio=f"Slot{match.group('slot')}",
        )

    def _build_apf_username_lifecycle(
        self,
        record: RawSyslogRecord,
        match: re.Match[str],
    ) -> ParseOutcome:
        return self._build_noise_unknown(
            record,
            match.group("ap_mac"),
            match.group("mnemonic"),
            client_mac=match.group("client_mac"),
        )

    def _build_apf_username_delete_failed(
        self,
        record: RawSyslogRecord,
        match: re.Match[str],
    ) -> ParseOutcome:
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            "client_state:user_name_delete_failed",
            client_mac=match.group("client_mac"),
        )

    def _build_sntp_receive_issue(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        reason = self._slug_reason(match.group("mnemonic")) or "sntp_receive_issue"
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            f"control_plane:{reason}",
        )

    def _build_arp_map_delete_failed(
        self,
        record: RawSyslogRecord,
        match: re.Match[str],
    ) -> ParseOutcome:
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            "client_state:arp_mapping_delete_conflict",
            client_mac=match.group("client_mac"),
            client_ip=match.group("client_ip"),
        )

    def _build_aid_stale_station(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            "client_state:aid_stale_station",
            client_mac=match.group("client_mac"),
            severity=Severity.INFO,
        )

    def _build_rrm_missing_ap(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            "control_plane:rrm_unable_to_find_ap",
        )

    def _build_rrm_missing_client(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            "client_state:rrm_client_not_found",
            client_mac=match.group("client_mac"),
        )

    def _build_ap_db_entry_missing(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            "control_plane:lwapp_ap_db_entry_missing",
        )

    def _build_target_ap_control_plane_issue(
        self,
        record: RawSyslogRecord,
        match: re.Match[str],
    ) -> ParseOutcome:
        reason_by_mnemonic = {
            "CAPWAP-3-MAX_RETRANSMISSIONS_REACHED": "control_plane:capwap_max_retransmissions",
            "LWAPP-3-VENDOR_PLD_VALIDATE_ERR": "control_plane:lwapp_vendor_payload_validation_failed",
            "LWAPP-3-WLAN_ERR2": "control_plane:lwapp_3_wlan_err2",
        }
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            reason_by_mnemonic[match.group("mnemonic")],
        )

    def _build_log_q_ind_assocreq(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_assocreq_failure(record, match, reason_prefix="assocreq_proc_failed")

    def _build_assocreq_failure(
        self,
        record: RawSyslogRecord,
        match: re.Match[str],
        *,
        reason_prefix: str,
    ):
        ap_mac = normalize_mac(match.group("ap_mac"))
        reason = self._slug_reason(match.group("reason"))
        reason_code = f"{reason_prefix}:{reason}" if reason else reason_prefix
        return self.make_event(
            record,
            event_type=EventType.AUTH_FAILURE,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            ssid=match.group("ssid").strip(),
            severity=Severity.ERROR,
            reason_code=reason_code,
        )

    def _build_aaa_auth_admin_user(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_noise_unknown(
            record,
            match.group("ap_mac"),
            match.group("mnemonic"),
            reason_code="noise:aaa_auth_admin_user",
        )

    def _build_mm_member_sanity_zero_node(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_noise_unknown(record, match.group("ap_mac"), match.group("mnemonic"))

    def _build_controller_startup_noise(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_noise_unknown(record, match.group("ap_mac"), match.group("mnemonic"))

    def _build_controller_message_noise(self, record: RawSyslogRecord, match: re.Match[str]):
        return self._build_noise_unknown(record, match.group("ap_mac"), match.group("mnemonic"))

    def _build_lwapp_client_mode(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        mode = match.group("mode").lower()
        if mode == "connected":
            return self._build_noise_unknown(
                record,
                match.group("ap_mac"),
                "LWAPP-3-CLIENTERRORLOG",
                reason_code="noise:lwapp_connected_mode",
            )
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            "control_plane:lwapp_standalone_mode",
        )

    def _build_control_plane_issue(self, record: RawSyslogRecord, match: re.Match[str]) -> ParseOutcome:
        reason = self._slug_reason(match.group("mnemonic")) or "control_plane"
        return self._build_reasoned_unknown(
            record,
            match.group("ap_mac"),
            f"control_plane:{reason}",
        )

    def _build_reasoned_unknown(
        self,
        record: RawSyslogRecord,
        ap_mac_raw: str,
        reason_code: str,
        *,
        client_mac: str | None = None,
        client_ip: str | None = None,
        radio: str | None = None,
        severity: Severity | None = None,
    ) -> ParseOutcome:
        ap_mac = normalize_mac(ap_mac_raw)
        return ParseOutcome(
            status=ParseStatus.UNKNOWN_EVENT,
            event=self.make_event(
                record,
                event_type=EventType.UNKNOWN_WIFI_EVENT,
                device_id=ap_mac or record.sender_ip,
                ap_name=self._mobility_express_ap_name(record, ap_mac),
                ap_mac=ap_mac,
                client_mac=client_mac,
                client_ip=client_ip,
                radio=radio,
                severity=severity,
                reason_code=reason_code,
            ),
        )

    def _build_dot1x_11r_forced_auth(self, record: RawSyslogRecord, match: re.Match[str]):
        ap_mac = normalize_mac(match.group("ap_mac"))
        return self.make_event(
            record,
            event_type=EventType.ROAM_SUCCESS,
            device_id=ap_mac or record.sender_ip,
            ap_name=self._mobility_express_ap_name(record, ap_mac),
            ap_mac=ap_mac,
            client_mac=match.group("client_mac"),
            severity=Severity.INFO,
            reason_code="ft_auth_success",
        )

    def _build_auth_success(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.AUTH_SUCCESS,
            ap_name=match.group("ap_name"),
            client_mac=match.group("client_mac"),
            ssid=match.group("ssid"),
            severity=Severity.INFO,
        )

    def _build_roam_failure(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.ROAM_FAILURE,
            ap_name=match.group("source_ap"),
            client_mac=match.group("client_mac"),
            ssid=match.group("ssid"),
            severity=Severity.ERROR,
            reason_code=f"target:{match.group('target_ap')}",
            message=record.raw_message,
        )

    def _build_roam_success(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.ROAM_SUCCESS,
            ap_name=match.group("target_ap"),
            client_mac=match.group("client_mac"),
            ssid=match.group("ssid"),
            severity=Severity.INFO,
        )

    def _build_poor_rssi(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.POOR_RSSI,
            ap_name=match.group("ap_name"),
            client_mac=match.group("client_mac"),
            ssid=match.group("ssid"),
            severity=Severity.WARNING,
            reason_code=f"rssi:{match.group('rssi')}",
        )

    def _build_interference(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.CHANNEL_INTERFERENCE,
            ap_name=match.group("ap_name"),
            radio=match.group("radio"),
            channel=int(match.group("channel")),
            severity=Severity.WARNING,
        )

    def _build_ap_down(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.AP_DOWN,
            ap_name=match.group("ap_name"),
            severity=Severity.CRITICAL,
        )

    def _build_ap_up(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.AP_UP,
            ap_name=match.group("ap_name"),
            severity=Severity.INFO,
        )

    def _build_dfs(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.RADAR_OR_DFS_EVENT,
            ap_name=match.group("ap_name"),
            radio=match.group("radio"),
            channel=int(match.group("channel")),
            severity=Severity.WARNING,
        )

    def _build_dhcp_issue(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.DHCP_ISSUE,
            ap_name=match.group("ap_name"),
            client_mac=normalize_mac(match.group("client_mac")),
            ssid=match.group("ssid"),
            severity=Severity.ERROR,
        )

    @staticmethod
    def _slug_reason(value: str | None) -> str | None:
        if not value:
            return None
        return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")

    def _mobility_express_ap_name(self, record: RawSyslogRecord, ap_mac: str | None) -> str:
        return self.extract_ap_name(record.raw_message) or ap_mac or record.sender_ip

    def _build_dns_issue(self, record: RawSyslogRecord, match: re.Match[str]):
        return self.make_event(
            record,
            event_type=EventType.DNS_ISSUE,
            ap_name=match.group("ap_name"),
            client_mac=normalize_mac(match.group("client_mac")),
            ssid=match.group("ssid"),
            severity=Severity.ERROR,
        )
