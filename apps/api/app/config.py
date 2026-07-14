from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    log_level: str = "INFO"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:3b"
    ollama_timeout_seconds: int = 240
    database_url: str = "sqlite:///./boundedscan.db"
    broker_url: str = "amqp://boundedscan:change-me@localhost:5672//"
    redis_url: str = "redis://localhost:6379/0"
    task_always_eager: bool = True
    auth_enabled: bool = False
    bootstrap_admin_email: str = "admin@boundedscan.local"
    bootstrap_admin_password: str | None = None
    session_ttl_hours: int = 8
    cookie_secure: bool = False
    master_key: str | None = None
    demo_mode: bool = False
    demo_targets: str = "http://demo-web:8080,http://juice-shop:3000"
    report_dir: str = "./data/reports"
    scanner_tool_timeout_seconds: int = 180
    scanner_output_limit_bytes: int = 5_000_000
    nuclei_templates_dir: str = "../../packages/scanner-adapters/nuclei-templates"
    intel_offline: bool = False

    model_config = SettingsConfigDict(env_prefix="BOUNDEDSCAN_", env_file=".env")

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

    @property
    def demo_target_list(self) -> list[str]:
        return [target.strip() for target in self.demo_targets.split(",") if target.strip()]

    def validate_runtime(self) -> None:
        """Reject demonstration secrets in an authenticated, non-demo deployment."""
        if self.demo_mode or not self.auth_enabled:
            return

        errors: list[str] = []
        password = self.bootstrap_admin_password or ""
        master_key = self.master_key or ""
        if not password:
            errors.append("BOUNDEDSCAN_BOOTSTRAP_ADMIN_PASSWORD is required")
        elif password in {"change-me-before-use", "boundedscan-demo-2026!"}:
            errors.append("BOUNDEDSCAN_BOOTSTRAP_ADMIN_PASSWORD must not use an example value")
        if not master_key:
            errors.append("BOUNDEDSCAN_MASTER_KEY is required")
        elif master_key == "replace-with-a-random-secret-before-use":
            errors.append("BOUNDEDSCAN_MASTER_KEY must not use the example value")
        if "change-me" in self.database_url:
            errors.append("BOUNDEDSCAN_DATABASE_URL must not contain the example database password")
        if "change-me" in self.broker_url:
            errors.append("BOUNDEDSCAN_BROKER_URL must not contain the example broker password")
        if errors:
            raise RuntimeError("Unsafe runtime configuration: " + "; ".join(errors))


settings = Settings()
