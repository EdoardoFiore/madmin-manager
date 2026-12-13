"""
Manager settings: one row (id=1).
"""
import re
from typing import Optional
from urllib.parse import urlsplit

from pydantic import field_validator
from sqlmodel import Field, SQLModel


class SystemSettings(SQLModel, table=True):
    __tablename__ = "system_settings"

    id: int = Field(default=1, primary_key=True)
    company_name: str = Field(default="MADMIN Manager", max_length=100)
    primary_color: str = Field(default="#206bc4", max_length=7)
    default_language: str = Field(default="it", max_length=5)
    password_max_age_days: int = Field(default=0)

    # https://host:port the instances connect to (agent endpoint, mTLS):
    # written into every enrollment token
    agent_url: str = Field(default="", max_length=255)
    # Host operators use to reach the support ports (defaults to agent_url's)
    support_host: str = Field(default="", max_length=255)
    support_port_min: int = Field(default=9100)
    support_port_max: int = Field(default=9119)

    backup_interval_hours: int = Field(default=24)   # 0 = no scheduled backups
    backup_retention: int = Field(default=14)        # backups kept per instance

    license_validity_days: int = Field(default=30)   # lifetime of one license token

    # Registration without a token (approved later from Enrollment)
    registration_enabled: bool = Field(default=True)
    registration_allowed_cidrs: str = Field(default="", max_length=1000)  # comma-separated; empty = any
    registration_ttl_days: int = Field(default=14)
    registration_max_pending: int = Field(default=100)

    # Agent tuning, pushed in the answers to the reports (ranges: protocol.CONFIG_LIMITS)
    agent_report_interval: int = Field(default=60)
    agent_facts_interval: int = Field(default=300)
    agent_backoff_max: int = Field(default=60)

    # Release signing public keys (PEM, one or more): an uploaded release must
    # be signed by one of them. Empty = not checked here (the instances always check)
    release_keys: str = Field(default="", max_length=20000)   # Ed25519 and ML-DSA public keys (PEM)

    # E-mail notifications (ROADMAP 10.2): new registration request, SSH key to
    # approve, rollout halted, failed update or kernel trial, instance in
    # rescue, new critical vulnerability. No host = no e-mail (the menu badges
    # stay). Recipients: notify_to, or every active superuser with an e-mail.
    smtp_host: str = Field(default="", max_length=255)
    smtp_port: int = Field(default=587)
    smtp_encryption: str = Field(default="tls", max_length=4)   # none | tls | ssl
    smtp_username: str = Field(default="", max_length=255)
    smtp_password: Optional[str] = Field(default=None, max_length=1000)   # encrypted, never returned
    smtp_from: str = Field(default="", max_length=255)
    notify_to: str = Field(default="", max_length=1000)

    # LDAP / Active Directory users (ROADMAP 10.3, manager.ldapauth). Local
    # users always keep working; a local username is never looked up in LDAP.
    ldap_enabled: bool = Field(default=False)
    ldap_url: str = Field(default="", max_length=255)          # ldaps://host:636 or ldap://host (StartTLS)
    ldap_bind_dn: str = Field(default="", max_length=500)      # service account for the searches
    ldap_bind_password: Optional[str] = Field(default=None, max_length=1000)   # encrypted, never returned
    ldap_base_dn: str = Field(default="", max_length=500)
    ldap_user_filter: str = Field(default="(|(uid={username})(sAMAccountName={username}))", max_length=500)
    ldap_ca_pem: str = Field(default="", max_length=20000)     # CA of the directory; "" = system CAs
    # False: still encrypted, but the server is not checked (self-signed or an IP in the URL)
    ldap_verify_cert: bool = Field(default=True)
    # ldap:// only. False: no encryption at all (a controller without a certificate
    # cannot do StartTLS): passwords travel in clear, closed networks only
    ldap_starttls: bool = Field(default=True)
    # Access rules: [{"user": "<login name>" | "group": "<group DN>", "role": "superuser|partner|customer",
    #   "access": "rw|ro", "group_id": "<manager group, partner/customer only>"}].
    # A rule for the user wins over the group rules, then the first group rule that matches
    ldap_mappings: str = Field(default="[]", max_length=20000)

    # Automatic security updates of the instances (unattended-upgrades and the
    # service restarts of needrestart): daily time, time zone, random delay.
    # A group can set its own time (InstanceGroup.autoupdate_time).
    autoupdate_time: str = Field(default="03:00", max_length=5)
    autoupdate_tz: str = Field(default="Europe/Rome", max_length=60)
    autoupdate_randomize: int = Field(default=30)

    # Automatic MADMIN security updates (protocol "Automatic updates"): the
    # instances are spread over this many rings, one night apart; ring 0 is
    # the instances labelled canary
    update_rings: int = Field(default=4)
    # Automatic suspension: a release is held (hold_by "auto") when at least
    # this share of the instances of rings 0-1 that tried it rolled back or
    # failed. 0 = never
    update_auto_hold_percent: int = Field(default=10)

    # Who may download from /repo/ (signed index and releases):
    # registered = a certificate of this manager (enrolled, or disconnected
    # keeping the updates); public = anyone, standalone instances included
    repo_access: str = Field(default="registered", max_length=12)

    updated_at: Optional[str] = Field(default=None)


class SystemSettingsUpdate(SQLModel):
    company_name: Optional[str] = None
    primary_color: Optional[str] = None
    default_language: Optional[str] = None
    password_max_age_days: Optional[int] = None
    agent_url: Optional[str] = None
    support_host: Optional[str] = None
    support_port_min: Optional[int] = None
    support_port_max: Optional[int] = None
    backup_interval_hours: Optional[int] = None
    backup_retention: Optional[int] = None
    license_validity_days: Optional[int] = None
    registration_enabled: Optional[bool] = None
    registration_allowed_cidrs: Optional[str] = None
    registration_ttl_days: Optional[int] = None
    registration_max_pending: Optional[int] = None
    agent_report_interval: Optional[int] = None
    agent_facts_interval: Optional[int] = None
    agent_backoff_max: Optional[int] = None
    release_keys: Optional[str] = None
    smtp_host: Optional[str] = None
    smtp_port: Optional[int] = None
    smtp_encryption: Optional[str] = None
    smtp_username: Optional[str] = None
    smtp_password: Optional[str] = None   # "" = keep the stored one
    smtp_from: Optional[str] = None
    notify_to: Optional[str] = None
    ldap_enabled: Optional[bool] = None
    ldap_url: Optional[str] = None
    ldap_bind_dn: Optional[str] = None
    ldap_bind_password: Optional[str] = None   # "" = keep the stored one
    ldap_base_dn: Optional[str] = None
    ldap_user_filter: Optional[str] = None
    ldap_ca_pem: Optional[str] = None
    ldap_verify_cert: Optional[bool] = None
    ldap_starttls: Optional[bool] = None
    ldap_mappings: Optional[str] = None
    autoupdate_time: Optional[str] = None
    autoupdate_tz: Optional[str] = None
    autoupdate_randomize: Optional[int] = None
    update_rings: Optional[int] = None
    update_auto_hold_percent: Optional[int] = None
    repo_access: Optional[str] = None

    @field_validator("update_auto_hold_percent")
    @classmethod
    def _auto_hold(cls, v):
        if v is not None and not 0 <= v <= 100:
            raise ValueError("Sospensione automatica: 0-100 %")
        return v

    @field_validator("repo_access")
    @classmethod
    def _repo_access(cls, v):
        if v is not None and v not in ("registered", "public"):
            raise ValueError("Accesso al repository: registered o public")
        return v

    @field_validator("update_rings")
    @classmethod
    def _rings(cls, v):
        from manager.agents.protocol import UPDATE_RINGS_MAX
        if v is not None and not 1 <= v <= UPDATE_RINGS_MAX:
            raise ValueError(f"Turni: 1-{UPDATE_RINGS_MAX}")
        return v

    @field_validator("autoupdate_time")
    @classmethod
    def _au_time(cls, v):
        if v is not None and not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", v):
            raise ValueError("Ora: HH:MM")
        return v

    @field_validator("autoupdate_tz")
    @classmethod
    def _au_tz(cls, v):
        if v is not None:
            from zoneinfo import ZoneInfo
            try:
                ZoneInfo(v)
            except Exception:
                raise ValueError("Fuso orario sconosciuto (es. Europe/Rome)")
        return v

    @field_validator("autoupdate_randomize")
    @classmethod
    def _au_rand(cls, v):
        if v is not None and not 0 <= v <= 180:
            raise ValueError("Ritardo casuale: 0-180 minuti")
        return v

    @field_validator("ldap_url")
    @classmethod
    def _ldap_url(cls, v):
        if v and not re.match(r"^ldaps?://[^/\s]+$", v):
            raise ValueError("URL LDAP: ldaps://host[:porta] o ldap://host[:porta] (con StartTLS)")
        return v

    @field_validator("ldap_user_filter")
    @classmethod
    def _ldap_filter(cls, v):
        if v is not None and v and "{username}" not in v:
            raise ValueError("Il filtro deve contenere {username}")
        return v

    @field_validator("ldap_mappings")
    @classmethod
    def _ldap_mappings(cls, v):
        if v:
            from manager.ldapauth import parse_mappings
            parse_mappings(v)
        return v

    @field_validator("smtp_encryption")
    @classmethod
    def _enc(cls, v):
        if v is not None and v not in ("none", "tls", "ssl"):
            raise ValueError("Cifratura: none, tls o ssl")
        return v

    @field_validator("smtp_port")
    @classmethod
    def _smtp_port(cls, v):
        if v is not None and not 1 <= v <= 65535:
            raise ValueError("Porta non valida")
        return v

    @field_validator("notify_to", "smtp_from")
    @classmethod
    def _emails(cls, v):
        if v:
            for a in (x.strip() for x in v.split(",")):
                if a and not re.match(r"^[^@\s,]+@[^@\s,]+\.[^@\s,]+$", a):
                    raise ValueError(f"Indirizzo e-mail non valido: {a}")
        return v

    @field_validator("registration_allowed_cidrs")
    @classmethod
    def _cidrs(cls, v):
        if v:
            from manager.netutil import parse_cidrs
            v = ",".join(str(n) for n in parse_cidrs(v))
        return v

    @field_validator("registration_ttl_days")
    @classmethod
    def _ttl(cls, v):
        if v is not None and not 1 <= v <= 90:
            raise ValueError("Valore fuori intervallo (1-90)")
        return v

    @field_validator("registration_max_pending")
    @classmethod
    def _max_pending(cls, v):
        if v is not None and not 1 <= v <= 10000:
            raise ValueError("Valore fuori intervallo (1-10000)")
        return v

    @field_validator("primary_color")
    @classmethod
    def _color(cls, v):
        if v is not None and not re.fullmatch(r"#[0-9a-fA-F]{3,6}", v):
            raise ValueError("Colore non valido")
        return v

    @field_validator("default_language")
    @classmethod
    def _lang(cls, v):
        if v is not None and v not in ("it", "en"):
            raise ValueError("Lingua non supportata")
        return v

    @field_validator("agent_url")
    @classmethod
    def _agent_url(cls, v):
        if v:
            p = urlsplit(v)
            if p.scheme != "https" or not p.hostname or p.path not in ("", "/"):
                raise ValueError("URL agent non valido (atteso https://host:porta)")
            v = v.rstrip("/")
        return v

    @field_validator("support_host")
    @classmethod
    def _host(cls, v):
        if v and not re.fullmatch(r"[A-Za-z0-9.:-]{1,255}", v):
            raise ValueError("Host non valido")
        return v

    @field_validator("support_port_min", "support_port_max")
    @classmethod
    def _port(cls, v):
        if v is not None and not 1024 <= v <= 65535:
            raise ValueError("Porta fuori intervallo (1024-65535)")
        return v

    @field_validator("password_max_age_days", "backup_interval_hours")
    @classmethod
    def _non_negative(cls, v):
        if v is not None and not 0 <= v <= 3650:
            raise ValueError("Valore fuori intervallo")
        return v

    @field_validator("backup_retention")
    @classmethod
    def _retention(cls, v):
        if v is not None and not 1 <= v <= 365:
            raise ValueError("Valore fuori intervallo (1-365)")
        return v

    @field_validator("license_validity_days")
    @classmethod
    def _validity(cls, v):
        if v is not None and not 3 <= v <= 365:
            raise ValueError("Valore fuori intervallo (3-365)")
        return v

    @field_validator("agent_report_interval", "agent_facts_interval", "agent_backoff_max")
    @classmethod
    def _agent_config(cls, v, info):
        from manager.agents.protocol import CONFIG_LIMITS
        lo, hi, _ = CONFIG_LIMITS[info.field_name.removeprefix("agent_")]
        if v is not None and not lo <= v <= hi:
            raise ValueError(f"Valore fuori intervallo ({lo}-{hi})")
        return v

    @field_validator("release_keys")
    @classmethod
    def _release_keys(cls, v):
        if v:
            from manager.releases.service import load_keys
            load_keys(v)   # ValueError when a key is not an Ed25519 or ML-DSA public key
            v = v.strip() + "\n"
        return v

