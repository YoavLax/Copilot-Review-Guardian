"""Email notification service for security alerts."""

import logging
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

from .config_loader import EmailConfig
from .security_analyzer import SecurityAnalysisResult


logger = logging.getLogger(__name__)


class EmailNotifier:
    """Service for sending email notifications about security issues."""
    
    def __init__(self, config: EmailConfig):
        """Initialize the email notifier.
        
        Args:
            config: Email configuration with SMTP settings.
        """
        self.config = config
    
    def _get_severity_color(self, severity: str) -> str:
        """Get HTML color for severity level.
        
        Args:
            severity: The severity level.
            
        Returns:
            HTML color code.
        """
        colors = {
            "critical": "#dc3545",  # Red
            "high": "#fd7e14",      # Orange
            "medium": "#ffc107",    # Yellow
            "low": "#28a745"        # Green
        }
        return colors.get(severity.lower() if severity else "", "#6c757d")
    
    def _build_html_report(self, security_issues: list[SecurityAnalysisResult], repository: str) -> str:
        """Build an HTML email report for security issues.
        
        Args:
            security_issues: List of security-related analysis results.
            repository: The repository name.
            
        Returns:
            HTML string for the email body.
        """
        # Group by severity
        by_severity = {"critical": [], "high": [], "medium": [], "low": []}
        for issue in security_issues:
            severity = (issue.severity or "low").lower()
            if severity in by_severity:
                by_severity[severity].append(issue)
        
        # Count by severity
        severity_counts = {k: len(v) for k, v in by_severity.items()}
        
        # Get unique PRs with their highest severity
        pr_info = {}  # pr_number -> {title, url, highest_severity, issue_count}
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        for issue in security_issues:
            pr_num = issue.comment.pr_number
            severity = (issue.severity or "low").lower()
            if pr_num not in pr_info:
                pr_info[pr_num] = {
                    "title": issue.comment.pr_title,
                    "url": issue.comment.pr_url,
                    "highest_severity": severity,
                    "issue_count": 1
                }
            else:
                pr_info[pr_num]["issue_count"] += 1
                if severity_order.get(severity, 3) < severity_order.get(pr_info[pr_num]["highest_severity"], 3):
                    pr_info[pr_num]["highest_severity"] = severity
        
        # Build PR list HTML
        pr_list_html = ""
        for pr_num in sorted(pr_info.keys(), key=lambda x: severity_order.get(pr_info[x]["highest_severity"], 3)):
            info = pr_info[pr_num]
            color = self._get_severity_color(info["highest_severity"])
            pr_list_html += f'''
                <li style="margin: 5px 0;">
                    <a href="{info["url"]}" style="color: #0366d6; text-decoration: none;">PR #{pr_num}: {info["title"]}</a>
                    <span style="background-color: {color}; color: white; padding: 2px 6px; border-radius: 10px; font-size: 11px; margin-left: 8px;">{info["highest_severity"].upper()}</span>
                    <span style="color: #586069; font-size: 12px;">({info["issue_count"]} issue{"s" if info["issue_count"] > 1 else ""})</span>
                </li>'''
        
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <style>
        * {{ box-sizing: border-box; }}
        body {{ 
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; 
            line-height: 1.6; 
            color: #1a1a2e; 
            background: linear-gradient(135deg, #0f0f23 0%, #1a1a2e 100%);
            margin: 0;
            padding: 20px;
        }}
        .container {{ 
            max-width: 900px; 
            margin: 0 auto; 
            background: #ffffff;
            border-radius: 16px;
            box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.4);
            overflow: hidden;
        }}
        .header {{ 
            background: linear-gradient(135deg, #dc2626 0%, #7f1d1d 50%, #1a1a2e 100%);
            color: white; 
            padding: 30px 40px;
            position: relative;
            overflow: hidden;
        }}
        .header::before {{
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: url("data:image/svg+xml,%3Csvg width='60' height='60' viewBox='0 0 60 60' xmlns='http://www.w3.org/2000/svg'%3E%3Cg fill='none' fill-rule='evenodd'%3E%3Cg fill='%23ffffff' fill-opacity='0.05'%3E%3Cpath d='M36 34v-4h-2v4h-4v2h4v4h2v-4h4v-2h-4zm0-30V0h-2v4h-4v2h4v4h2V6h4V4h-4zM6 34v-4H4v4H0v2h4v4h2v-4h4v-2H6zM6 4V0H4v4H0v2h4v4h2V6h4V4H6z'/%3E%3C/g%3E%3C/g%3E%3C/svg%3E");
            opacity: 0.3;
        }}
        .header-content {{ position: relative; z-index: 1; }}
        .header h1 {{ 
            margin: 0; 
            font-size: 28px; 
            font-weight: 700;
            display: flex;
            align-items: center;
            gap: 12px;
        }}
        .shield-icon {{
            width: 40px;
            height: 40px;
            background: rgba(255,255,255,0.2);
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 24px;
        }}
        .header p {{ 
            margin: 8px 0 0 0; 
            opacity: 0.9;
            font-size: 14px;
            display: flex;
            align-items: center;
            gap: 8px;
        }}
        .alert-banner {{
            background: linear-gradient(90deg, #fef2f2, #fee2e2);
            border-left: 4px solid #dc2626;
            padding: 16px 24px;
            margin: 0;
            display: flex;
            align-items: center;
            gap: 12px;
        }}
        .alert-banner .alert-icon {{
            font-size: 24px;
        }}
        .alert-banner .alert-text {{
            font-weight: 600;
            color: #991b1b;
        }}
        .summary {{ 
            background: #f8fafc; 
            padding: 24px 40px; 
            border-bottom: 1px solid #e2e8f0;
        }}
        .summary-title {{
            font-size: 18px;
            font-weight: 600;
            color: #1e293b;
            margin-bottom: 16px;
            display: flex;
            align-items: center;
            gap: 8px;
        }}
        .summary-grid {{ 
            display: grid; 
            grid-template-columns: repeat(4, 1fr); 
            gap: 12px; 
            margin-bottom: 24px;
        }}
        .summary-item {{ 
            text-align: center; 
            padding: 16px 12px; 
            border-radius: 12px;
            position: relative;
            overflow: hidden;
        }}
        .summary-item::before {{
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 4px;
        }}
        .summary-item.critical {{ 
            background: linear-gradient(180deg, #fef2f2 0%, #ffffff 100%); 
            border: 1px solid #fecaca;
        }}
        .summary-item.critical::before {{ background: #dc2626; }}
        .summary-item.critical .count {{ color: #dc2626; }}
        .summary-item.high {{ 
            background: linear-gradient(180deg, #fff7ed 0%, #ffffff 100%); 
            border: 1px solid #fed7aa;
        }}
        .summary-item.high::before {{ background: #ea580c; }}
        .summary-item.high .count {{ color: #ea580c; }}
        .summary-item.medium {{ 
            background: linear-gradient(180deg, #fefce8 0%, #ffffff 100%); 
            border: 1px solid #fef08a;
        }}
        .summary-item.medium::before {{ background: #ca8a04; }}
        .summary-item.medium .count {{ color: #ca8a04; }}
        .summary-item.low {{ 
            background: linear-gradient(180deg, #f0fdf4 0%, #ffffff 100%); 
            border: 1px solid #bbf7d0;
        }}
        .summary-item.low::before {{ background: #16a34a; }}
        .summary-item.low .count {{ color: #16a34a; }}
        .summary-item .count {{ 
            font-size: 32px; 
            font-weight: 700; 
            line-height: 1;
        }}
        .summary-item .label {{ 
            font-size: 11px; 
            text-transform: uppercase; 
            letter-spacing: 0.5px;
            color: #64748b;
            margin-top: 4px;
            font-weight: 600;
        }}
        .pr-list {{
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            padding: 16px 20px;
        }}
        .pr-list-title {{
            font-size: 14px;
            font-weight: 600;
            color: #475569;
            margin-bottom: 12px;
            display: flex;
            align-items: center;
            gap: 6px;
        }}
        .pr-list ul {{
            margin: 0;
            padding: 0;
            list-style: none;
        }}
        .pr-list li {{
            padding: 8px 0;
            border-bottom: 1px solid #f1f5f9;
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 8px;
        }}
        .pr-list li:last-child {{ border-bottom: none; }}
        .pr-list a {{
            color: #2563eb;
            text-decoration: none;
            font-weight: 500;
        }}
        .pr-list a:hover {{ text-decoration: underline; }}
        .issues-section {{
            padding: 24px 40px;
        }}
        .section-header {{
            font-size: 20px;
            font-weight: 700;
            color: #1e293b;
            margin-bottom: 20px;
            padding-bottom: 12px;
            border-bottom: 2px solid #e2e8f0;
            display: flex;
            align-items: center;
            gap: 10px;
        }}
        .issue {{ 
            background: #ffffff; 
            border: 1px solid #e2e8f0; 
            border-radius: 12px; 
            margin: 16px 0; 
            overflow: hidden;
            box-shadow: 0 1px 3px rgba(0,0,0,0.05);
            transition: box-shadow 0.2s;
        }}
        .issue:hover {{
            box-shadow: 0 4px 12px rgba(0,0,0,0.1);
        }}
        .issue-header {{ 
            padding: 16px 20px; 
            border-bottom: 1px solid #e2e8f0; 
            display: flex; 
            justify-content: space-between; 
            align-items: center;
            background: #f8fafc;
        }}
        .issue-header h3 {{ margin: 0; font-size: 15px; font-weight: 600; }}
        .issue-header h3 a {{ color: #1e293b; text-decoration: none; }}
        .issue-header h3 a:hover {{ color: #2563eb; }}
        .severity-badge {{ 
            padding: 6px 12px; 
            border-radius: 20px; 
            font-size: 11px; 
            font-weight: 700; 
            color: white;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        .issue-body {{ padding: 20px; }}
        .issue-meta {{ 
            display: flex;
            flex-wrap: wrap;
            gap: 16px;
            font-size: 13px; 
            color: #64748b; 
            margin-bottom: 16px;
            padding: 12px 16px;
            background: #f8fafc;
            border-radius: 8px;
        }}
        .issue-meta span {{ 
            display: flex;
            align-items: center;
            gap: 6px;
        }}
        .issue-comment {{ 
            background: #f1f5f9; 
            border-radius: 8px; 
            padding: 16px; 
            margin: 16px 0; 
            border-left: 4px solid #3b82f6;
        }}
        .issue-comment-title {{
            font-size: 13px;
            font-weight: 600;
            color: #1e293b;
            margin-bottom: 8px;
            display: flex;
            align-items: center;
            gap: 6px;
        }}
        .issue-comment pre {{ 
            margin: 0; 
            white-space: pre-wrap; 
            word-wrap: break-word; 
            font-size: 13px;
            color: #334155;
            font-family: inherit;
        }}
        .issue-explanation {{ 
            margin-top: 16px; 
            padding: 16px; 
            background: linear-gradient(135deg, #fef3c7 0%, #fef9c3 100%); 
            border-radius: 8px; 
            font-size: 14px;
            border: 1px solid #fde68a;
        }}
        .issue-explanation-title {{
            font-weight: 600;
            color: #92400e;
            margin-bottom: 6px;
            display: flex;
            align-items: center;
            gap: 6px;
        }}
        .issue-explanation p {{
            margin: 0;
            color: #78350f;
        }}
        .code-block {{ 
            background: #0f172a; 
            color: #e2e8f0; 
            padding: 16px; 
            border-radius: 8px; 
            overflow-x: auto; 
            font-family: 'SF Mono', 'Consolas', 'Monaco', monospace; 
            font-size: 12px; 
            margin: 16px 0;
            border: 1px solid #1e293b;
        }}
        .code-block pre {{
            margin: 0;
        }}
        .view-link {{
            display: inline-flex;
            align-items: center;
            gap: 6px;
            color: #2563eb;
            text-decoration: none;
            font-size: 14px;
            font-weight: 500;
            padding: 8px 16px;
            background: #eff6ff;
            border-radius: 6px;
            margin-top: 12px;
        }}
        .view-link:hover {{
            background: #dbeafe;
        }}
        .footer {{ 
            text-align: center; 
            padding: 24px 40px; 
            background: #1e293b;
            color: #94a3b8; 
            font-size: 12px;
        }}
        .footer p {{ margin: 4px 0; }}
        .footer-logo {{
            font-size: 16px;
            font-weight: 600;
            color: #e2e8f0;
            margin-bottom: 8px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="header-content">
                <h1>
                    <span class="shield-icon">🛡️</span>
                    Security Vulnerability Report
                </h1>
                <p>
                    <span>📂</span> {repository}
                    <span style="margin-left: 16px;">📅</span> {datetime.now().strftime('%B %d, %Y')}
                </p>
            </div>
        </div>
        
        <div class="alert-banner">
            <span class="alert-icon">⚠️</span>
            <span class="alert-text">{len(security_issues)} security issue{"s" if len(security_issues) != 1 else ""} detected by Copilot Code Review</span>
        </div>
        
        <div class="summary">
            <div class="summary-title">
                <span>📊</span> Severity Breakdown
            </div>
            <div class="summary-grid">
                <div class="summary-item critical">
                    <div class="count">{severity_counts['critical']}</div>
                    <div class="label">Critical</div>
                </div>
                <div class="summary-item high">
                    <div class="count">{severity_counts['high']}</div>
                    <div class="label">High</div>
                </div>
                <div class="summary-item medium">
                    <div class="count">{severity_counts['medium']}</div>
                    <div class="label">Medium</div>
                </div>
                <div class="summary-item low">
                    <div class="count">{severity_counts['low']}</div>
                    <div class="label">Low</div>
                </div>
            </div>
            
            <div class="pr-list">
                <div class="pr-list-title">
                    <span>🔗</span> Affected Pull Requests ({len(pr_info)})
                </div>
                <ul>
                    {pr_list_html}
                </ul>
            </div>
        </div>
        
        <div class="issues-section">
            <div class="section-header">
                <span>🔍</span> Detailed Findings
            </div>
"""
        
        # Add issues grouped by severity
        for severity in ["critical", "high", "medium", "low"]:
            issues = by_severity[severity]
            if not issues:
                continue
            
            for issue in issues:
                color = self._get_severity_color(severity)
                file_info = f"📁 {issue.comment.file_path}" if issue.comment.file_path else ""
                line_info = f" (Line {issue.comment.line_number})" if issue.comment.line_number else ""
                
                # Truncate comment if too long
                comment_preview = issue.comment.comment_body
                if len(comment_preview) > 500:
                    comment_preview = comment_preview[:500] + "..."
                
                # Prepare diff hunk if available - skip the @@ header line for cleaner display
                diff_html = ""
                if issue.comment.diff_hunk:
                    diff_lines = issue.comment.diff_hunk.split('\n')
                    # Remove the @@ header line if present, keep the actual code
                    if diff_lines and diff_lines[0].startswith('@@'):
                        diff_lines = diff_lines[1:]
                    diff_preview = '\n'.join(diff_lines)
                    if len(diff_preview) > 600:
                        diff_preview = diff_preview[:600] + "\n..."
                    if diff_preview.strip():  # Only show if there's actual content
                        diff_html = f'<div class="code-block"><pre>{diff_preview}</pre></div>'
                
                html += f"""
            <div class="issue">
                <div class="issue-header">
                    <h3><a href="{issue.comment.pr_url}">PR #{issue.comment.pr_number}: {issue.comment.pr_title}</a></h3>
                    <span class="severity-badge" style="background-color: {color};">{severity.upper()}</span>
                </div>
                <div class="issue-body">
                    <div class="issue-meta">
                        <span>👤 {issue.comment.pr_author}</span>
                        <span>📁 {issue.comment.file_path or 'N/A'}{line_info}</span>
                        <span>🏷️ {issue.security_category or 'Unclassified'}</span>
                    </div>
                    {diff_html}
                    <div class="issue-comment">
                        <div class="issue-comment-title">🤖 Copilot's Comment</div>
                        <pre>{comment_preview}</pre>
                    </div>
                    <div class="issue-explanation">
                        <div class="issue-explanation-title">🔎 Security Analysis</div>
                        <p>{issue.explanation}</p>
                    </div>
                    <a href="{issue.comment.comment_url}" class="view-link">
                        View on GitHub →
                    </a>
                </div>
            </div>
"""
        
        html += f"""
        </div>
        
        <div class="footer">
            <div class="footer-logo">🛡️ GitHub Security Scanner</div>
            <p>Automated security analysis powered by GitHub Copilot & Azure AI Foundry</p>
            <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}</p>
        </div>
    </div>
</body>
</html>
"""
        return html
    
    def _build_text_report(self, security_issues: list[SecurityAnalysisResult], repository: str) -> str:
        """Build a plain text email report for security issues.
        
        Args:
            security_issues: List of security-related analysis results.
            repository: The repository name.
            
        Returns:
            Plain text string for the email body.
        """
        lines = [
            "=" * 60,
            "SECURITY ALERT: Copilot Code Review",
            f"Repository: {repository}",
            "=" * 60,
            "",
            f"Found {len(security_issues)} security-related comment(s) from Copilot reviews.",
            "",
        ]
        
        for i, issue in enumerate(security_issues, 1):
            lines.extend([
                "-" * 60,
                f"Issue #{i}",
                f"PR: #{issue.comment.pr_number} - {issue.comment.pr_title}",
                f"URL: {issue.comment.pr_url}",
                f"Author: {issue.comment.pr_author}",
                f"Severity: {issue.severity or 'N/A'}",
                f"Category: {issue.security_category or 'N/A'}",
                f"File: {issue.comment.file_path or 'N/A'}",
                "",
                "Copilot's Comment:",
                issue.comment.comment_body[:500] + ("..." if len(issue.comment.comment_body) > 500 else ""),
                "",
                "Analysis:",
                issue.explanation,
                "",
                f"View on GitHub: {issue.comment.comment_url}",
                "",
            ])
        
        lines.extend([
            "=" * 60,
            f"Generated at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}",
            "GitHub Security Code Review Tool",
        ])
        
        return "\n".join(lines)
    
    def send_security_alert(self, security_issues: list[SecurityAnalysisResult], repository: str) -> bool:
        """Send an email alert for security issues.
        
        Args:
            security_issues: List of security-related analysis results.
            repository: The repository name.
            
        Returns:
            True if email was sent successfully, False otherwise.
        """
        if not security_issues:
            logger.info("No security issues to report, skipping email.")
            return True
        
        # Create message
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"🔒 Security Alert: {len(security_issues)} issue(s) found in {repository}"
        msg["From"] = self.config.sender_email
        msg["To"] = self.config.recipient_email
        
        # Build email content
        text_content = self._build_text_report(security_issues, repository)
        html_content = self._build_html_report(security_issues, repository)
        
        # Attach both versions
        msg.attach(MIMEText(text_content, "plain"))
        msg.attach(MIMEText(html_content, "html"))
        
        try:
            # Connect and send
            logger.info(f"Connecting to SMTP server {self.config.smtp_server}:{self.config.smtp_port}")
            
            with smtplib.SMTP(self.config.smtp_server, self.config.smtp_port) as server:
                if self.config.use_tls:
                    server.starttls()
                
                server.login(self.config.sender_email, self.config.sender_password)
                server.send_message(msg)
            
            logger.info(f"Security alert email sent successfully to {self.config.recipient_email}")
            return True
            
        except smtplib.SMTPAuthenticationError as e:
            logger.error(f"SMTP authentication failed: {e}")
            return False
        except smtplib.SMTPException as e:
            logger.error(f"SMTP error occurred: {e}")
            return False
        except Exception as e:
            logger.error(f"Failed to send email: {e}")
            return False
