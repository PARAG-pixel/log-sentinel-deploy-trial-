"""Configuration module for SentinelAI log analysis and security monitoring.

Provides centralized configuration management with environment variable overrides,
admin user management (default + dynamic), and runtime-configurable thresholds.
Default admins PARAG and ALIZA are immutable and can never be removed.
"""

import os
import logging
from typing import Set

logger = logging.getLogger(__name__)


class Config:
    """Central configuration for the SentinelAI application.

    Attributes:
        TOKEN_THRESHOLD: Maximum tokens allowed per user per day.
        RESTRICTED_RESOURCES: Set of resource names requiring admin access.
        DEFAULT_ADMINS: Immutable set of default admin usernames (lowercase).
        DYNAMIC_ADMINS: Mutable set of dynamically added admin usernames.
        LOG_MAX_SIZE_MB: Maximum allowed log file upload size in megabytes.
        HOST: Server bind host address.
        PORT: Server bind port number.
    """

    def __init__(self) -> None:
        """Initialize configuration with default values."""
        self.TOKEN_THRESHOLD: int = 50000
        self.RESTRICTED_RESOURCES: Set[str] = {
            'server-prod-01',
            'server-prod-02',
            'database-core',
            'vault-secrets',
            'admin-panel',
        }
        self.DEFAULT_ADMINS: Set[str] = {'parag', 'aliza'}
        self.DYNAMIC_ADMINS: Set[str] = set()
        self.LOG_MAX_SIZE_MB: int = 50
        self.HOST: str = '0.0.0.0'
        self.PORT: int = 8000

    def is_admin(self, username: str) -> bool:
        """Check whether a username belongs to an admin user.

        Performs a case-insensitive comparison against both default
        and dynamically added admin sets.

        Args:
            username: The username to check.

        Returns:
            True if the user is an admin, False otherwise.
        """
        normalized: str = username.strip().lower()
        all_admins: Set[str] = self.DEFAULT_ADMINS | self.DYNAMIC_ADMINS
        return normalized in all_admins

    def add_admin(self, username: str) -> None:
        """Add a username to the dynamic admin set.

        The username is normalized to lowercase before storage.
        If the username is already an admin (default or dynamic),
        a debug log is emitted but no error is raised.

        Args:
            username: The username to grant admin privileges.

        Raises:
            ValueError: If the username is empty or whitespace-only.
        """
        normalized: str = username.strip().lower()
        if not normalized:
            raise ValueError("Admin username cannot be empty")
        if normalized in self.DEFAULT_ADMINS:
            logger.debug(
                "User '%s' is already a default admin; skipping add",
                normalized,
            )
            return
        if normalized in self.DYNAMIC_ADMINS:
            logger.debug(
                "User '%s' is already a dynamic admin; skipping add",
                normalized,
            )
            return
        self.DYNAMIC_ADMINS.add(normalized)
        logger.info("Added dynamic admin: '%s'", normalized)

    def remove_admin(self, username: str) -> bool:
        """Remove a username from the dynamic admin set.

        Default admins (PARAG, ALIZA) cannot be removed. Only dynamically
        added admins may be revoked.

        Args:
            username: The username to revoke admin privileges from.

        Returns:
            True if the user was removed, False if not found or is a default admin.
        """
        normalized: str = username.strip().lower()
        if normalized in self.DEFAULT_ADMINS:
            logger.warning(
                "Cannot remove default admin '%s'; operation denied",
                normalized,
            )
            return False
        if normalized in self.DYNAMIC_ADMINS:
            self.DYNAMIC_ADMINS.discard(normalized)
            logger.info("Removed dynamic admin: '%s'", normalized)
            return True
        logger.debug(
            "User '%s' is not a dynamic admin; nothing to remove",
            normalized,
        )
        return False

    def get_all_admins(self) -> Set[str]:
        """Return the union of default and dynamic admin usernames.

        Returns:
            A set containing all admin usernames (lowercase).
        """
        return self.DEFAULT_ADMINS | self.DYNAMIC_ADMINS


def load_config() -> Config:
    """Load configuration from environment variables with fallback defaults.

    Reads the following environment variables:
        SENTINEL_TOKEN_THRESHOLD / TOKEN_THRESHOLD: int — token threshold per user per day.
        SENTINEL_HOST / HOST: str — server bind host.
        SENTINEL_PORT / PORT: int — server bind port.
        SENTINEL_LOG_MAX_SIZE_MB / LOG_MAX_SIZE_MB: int — max upload file size in MB.
        SENTINEL_RESTRICTED_RESOURCES / RESTRICTED_RESOURCES: str — comma-separated resource names.
        SENTINEL_DEFAULT_ADMINS / DEFAULT_ADMINS: str — comma-separated default admin usernames.

    Returns:
        A fully initialized Config instance.

    Raises:
        ValueError: If an environment variable contains an invalid value
            (e.g. non-integer for TOKEN_THRESHOLD).
    """
    config = Config()

    # --- TOKEN_THRESHOLD ---
    threshold_str: str = os.environ.get('SENTINEL_TOKEN_THRESHOLD', '') or os.environ.get('TOKEN_THRESHOLD', '')
    if threshold_str:
        try:
            config.TOKEN_THRESHOLD = int(threshold_str)
            logger.info("Loaded TOKEN_THRESHOLD=%d from env", config.TOKEN_THRESHOLD)
        except ValueError as exc:
            raise ValueError(
                f"TOKEN_THRESHOLD must be an integer, got '{threshold_str}'"
            ) from exc

    # --- HOST ---
    host_str: str = os.environ.get('SENTINEL_HOST', '') or os.environ.get('HOST', '')
    if host_str:
        config.HOST = host_str
        logger.info("Loaded HOST='%s' from env", config.HOST)

    # --- PORT ---
    port_str: str = os.environ.get('SENTINEL_PORT', '') or os.environ.get('PORT', '')
    if port_str:
        try:
            config.PORT = int(port_str)
            logger.info("Loaded PORT=%d from env", config.PORT)
        except ValueError as exc:
            raise ValueError(
                f"PORT must be an integer, got '{port_str}'"
            ) from exc

    # --- LOG_MAX_SIZE_MB ---
    size_str: str = os.environ.get('SENTINEL_LOG_MAX_SIZE_MB', '') or os.environ.get('LOG_MAX_SIZE_MB', '')
    if size_str:
        try:
            config.LOG_MAX_SIZE_MB = int(size_str)
            logger.info("Loaded LOG_MAX_SIZE_MB=%d from env", config.LOG_MAX_SIZE_MB)
        except ValueError as exc:
            raise ValueError(
                f"LOG_MAX_SIZE_MB must be an integer, got '{size_str}'"
            ) from exc

    # --- RESTRICTED_RESOURCES ---
    resources_str: str = os.environ.get('SENTINEL_RESTRICTED_RESOURCES', '') or os.environ.get('RESTRICTED_RESOURCES', '')
    if resources_str:
        config.RESTRICTED_RESOURCES = {
            r.strip().lower() for r in resources_str.split(',') if r.strip()
        }
        logger.info(
            "Loaded RESTRICTED_RESOURCES=%s from env",
            config.RESTRICTED_RESOURCES,
        )

    # --- DEFAULT_ADMINS ---
    admins_str: str = os.environ.get('SENTINEL_DEFAULT_ADMINS', '') or os.environ.get('DEFAULT_ADMINS', '')
    if admins_str:
        parsed_admins: Set[str] = {
            a.strip().lower() for a in admins_str.split(',') if a.strip()
        }
        # Always ensure parag and aliza are present
        parsed_admins.add('parag')
        parsed_admins.add('aliza')
        config.DEFAULT_ADMINS = parsed_admins
        logger.info(
            "Loaded DEFAULT_ADMINS=%s from env (parag & aliza guaranteed)",
            config.DEFAULT_ADMINS,
        )

    logger.info("Configuration loaded successfully")
    return config
