"""Configuration loader for the GitHub Security Code Review tool."""

import yaml
from pathlib import Path
from dataclasses import dataclass


@dataclass
class GitHubConfig:
    """GitHub configuration."""
    pat: str
    repository: str
    days_to_scan: int


@dataclass
class AzureAIFoundryConfig:
    """Azure AI Foundry configuration for Anthropic Claude."""
    endpoint: str
    api_key: str
    model: str


@dataclass
class EmailConfig:
    """Email configuration."""
    smtp_server: str
    smtp_port: int
    sender_email: str
    sender_password: str
    recipient_email: str
    use_tls: bool


@dataclass
class AppConfig:
    """Application configuration."""
    github: GitHubConfig
    azure_ai_foundry: AzureAIFoundryConfig
    email: EmailConfig


def load_config(config_path: str = "config.yaml") -> AppConfig:
    """Load configuration from YAML file.
    
    Args:
        config_path: Path to the configuration file.
        
    Returns:
        AppConfig object with all configuration settings.
        
    Raises:
        FileNotFoundError: If config file doesn't exist.
        ValueError: If required configuration is missing.
    """
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    
    with open(path, 'r', encoding='utf-8') as f:
        raw_config = yaml.safe_load(f)
    
    # Validate required sections
    required_sections = ['github', 'azure_ai_foundry', 'email']
    for section in required_sections:
        if section not in raw_config:
            raise ValueError(f"Missing required configuration section: {section}")
    
    github_config = GitHubConfig(
        pat=raw_config['github']['pat'],
        repository=raw_config['github']['repository'],
        days_to_scan=raw_config['github'].get('days_to_scan', 7)
    )
    
    azure_config = AzureAIFoundryConfig(
        endpoint=raw_config['azure_ai_foundry']['endpoint'],
        api_key=raw_config['azure_ai_foundry']['api_key'],
        model=raw_config['azure_ai_foundry']['model']
    )
    
    email_config = EmailConfig(
        smtp_server=raw_config['email']['smtp_server'],
        smtp_port=raw_config['email']['smtp_port'],
        sender_email=raw_config['email']['sender_email'],
        sender_password=raw_config['email']['sender_password'],
        recipient_email=raw_config['email']['recipient_email'],
        use_tls=raw_config['email'].get('use_tls', True)
    )
    
    return AppConfig(
        github=github_config,
        azure_ai_foundry=azure_config,
        email=email_config
    )
