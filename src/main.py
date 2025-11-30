"""Main entry point for the GitHub Security Code Review tool."""

import argparse
import logging
import sys
from pathlib import Path

from .config_loader import load_config
from .github_client import GitHubClient
from .security_analyzer import SecurityAnalyzer
from .email_notifier import EmailNotifier


def setup_logging(verbose: bool = False) -> None:
    """Configure logging for the application.
    
    Args:
        verbose: If True, set log level to DEBUG.
    """
    level = logging.DEBUG if verbose else logging.INFO
    
    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[
            logging.StreamHandler(sys.stdout)
        ]
    )
    
    # Reduce noise from third-party libraries
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("openai").setLevel(logging.WARNING)


def main() -> int:
    """Main function to run the security code review tool.
    
    Returns:
        Exit code (0 for success, non-zero for failure).
    """
    parser = argparse.ArgumentParser(
        description="Scan GitHub PRs for Copilot security-related review comments"
    )
    parser.add_argument(
        "-c", "--config",
        default="config.yaml",
        help="Path to configuration file (default: config.yaml)"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose (debug) logging"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run analysis but don't send emails"
    )
    
    args = parser.parse_args()
    
    setup_logging(args.verbose)
    logger = logging.getLogger(__name__)
    
    logger.info("=" * 60)
    logger.info("GitHub Security Code Review Tool")
    logger.info("=" * 60)
    
    # Load configuration
    try:
        logger.info(f"Loading configuration from: {args.config}")
        config = load_config(args.config)
        logger.info(f"Repository: {config.github.repository}")
        logger.info(f"Scan window: Last {config.github.days_to_scan} days")
    except FileNotFoundError as e:
        logger.error(f"Configuration file not found: {e}")
        return 1
    except Exception as e:
        logger.error(f"Failed to load configuration: {e}")
        return 1
    
    # Step 1: Fetch PRs and Copilot comments
    logger.info("-" * 60)
    logger.info("Step 1: Fetching PRs and Copilot comments from GitHub")
    logger.info("-" * 60)
    
    try:
        github_client = GitHubClient(config.github)
        copilot_comments = github_client.scan_all_prs_for_copilot_comments()
    except Exception as e:
        logger.error(f"Failed to fetch GitHub data: {e}")
        return 1
    
    if not copilot_comments:
        logger.info("No Copilot comments found in the specified time range.")
        logger.info("Scan complete. No security issues to report.")
        return 0
    
    logger.info(f"Found {len(copilot_comments)} Copilot comment(s) to analyze")
    
    # Step 2: Analyze comments for security issues
    logger.info("-" * 60)
    logger.info("Step 2: Analyzing comments for security issues using Azure AI Foundry (Claude)")
    logger.info("-" * 60)
    
    try:
        analyzer = SecurityAnalyzer(config.azure_ai_foundry)
        analysis_results = analyzer.analyze_comments_batch(copilot_comments)
        security_issues = analyzer.get_security_issues(analysis_results)
    except Exception as e:
        logger.error(f"Failed to analyze comments: {e}")
        return 1
    
    logger.info(f"Analysis complete: {len(security_issues)} security-related issue(s) found")
    
    # Log summary of findings
    if security_issues:
        logger.warning("-" * 60)
        logger.warning("Security Issues Summary:")
        logger.warning("-" * 60)
        for issue in security_issues:
            logger.warning(
                f"  [{issue.severity.upper() if issue.severity else 'N/A'}] "
                f"PR #{issue.comment.pr_number} - {issue.security_category or 'Unclassified'}"
            )
    
    # Step 3: Send email notification (disabled for now)
    logger.info("-" * 60)
    logger.info("Step 3: Email notification (DISABLED)")
    logger.info("-" * 60)
    
    if security_issues:
        logger.info(f"Would send email to: {config.email.recipient_email}")
        logger.info("Email sending is currently disabled. Security issues printed above.")
        
        # Generate email body and save to file for review
        notifier = EmailNotifier(config.email)
        html_body = notifier._build_html_report(security_issues, config.github.repository)
        
        output_file = Path("email_report.html")
        output_file.write_text(html_body, encoding="utf-8")
        logger.info(f"Email body saved to: {output_file.absolute()}")
    else:
        logger.info("No security issues found, no email would be sent")
    
    # Final summary
    logger.info("=" * 60)
    logger.info("Scan Complete!")
    logger.info(f"  - PRs scanned: {len(github_client.get_pull_requests())}")
    logger.info(f"  - Copilot comments analyzed: {len(copilot_comments)}")
    logger.info(f"  - Security issues found: {len(security_issues)}")
    if security_issues and not args.dry_run:
        logger.info(f"  - Email sent to: {config.email.recipient_email}")
    logger.info("=" * 60)
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
