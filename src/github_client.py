"""GitHub API client for fetching PR reviews."""

import logging
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass
from typing import Optional

import requests
from dateutil import parser as date_parser

from .config_loader import GitHubConfig


logger = logging.getLogger(__name__)

# Copilot bot identifiers
COPILOT_BOT_LOGINS = ["copilot[bot]", "github-copilot[bot]"]


@dataclass
class CopilotComment:
    """Represents a Copilot review comment."""
    pr_number: int
    pr_title: str
    pr_url: str
    pr_author: str
    comment_id: int
    comment_body: str
    comment_url: str
    file_path: Optional[str]
    diff_hunk: Optional[str]
    line_number: Optional[int]
    created_at: datetime


@dataclass
class PullRequest:
    """Represents a GitHub Pull Request."""
    number: int
    title: str
    url: str
    author: str
    state: str
    created_at: datetime
    updated_at: datetime


class GitHubClient:
    """Client for interacting with GitHub API."""
    
    BASE_URL = "https://api.github.com"
    
    def __init__(self, config: GitHubConfig):
        """Initialize the GitHub client.
        
        Args:
            config: GitHub configuration with PAT and repository info.
        """
        self.config = config
        self.owner, self.repo = config.repository.split('/')
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {config.pat}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"
        })
    
    def _make_request(self, endpoint: str, params: Optional[dict] = None) -> dict | list:
        """Make a GET request to the GitHub API.
        
        Args:
            endpoint: API endpoint (relative to base URL).
            params: Optional query parameters.
            
        Returns:
            JSON response from the API.
            
        Raises:
            requests.HTTPError: If the request fails.
        """
        url = f"{self.BASE_URL}{endpoint}"
        response = self.session.get(url, params=params)
        response.raise_for_status()
        return response.json()
    
    def _paginate(self, endpoint: str, params: Optional[dict] = None) -> list:
        """Paginate through all results from a GitHub API endpoint.
        
        Args:
            endpoint: API endpoint (relative to base URL).
            params: Optional query parameters.
            
        Returns:
            All results from all pages.
        """
        results = []
        params = params or {}
        params["per_page"] = 100
        page = 1
        
        while True:
            params["page"] = page
            response = self._make_request(endpoint, params)
            
            if not response:
                break
                
            results.extend(response)
            
            if len(response) < 100:
                break
                
            page += 1
        
        return results
    
    def get_pull_requests(self, state: str = "all") -> list[PullRequest]:
        """Get pull requests from the repository.
        
        Args:
            state: PR state filter ('open', 'closed', 'all').
            
        Returns:
            List of PullRequest objects within the configured time range.
        """
        endpoint = f"/repos/{self.owner}/{self.repo}/pulls"
        params = {"state": state, "sort": "updated", "direction": "desc"}
        
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=self.config.days_to_scan)
        
        prs = []
        for pr_data in self._paginate(endpoint, params):
            updated_at = date_parser.parse(pr_data["updated_at"])
            
            # Stop if we've gone past our time window
            if updated_at < cutoff_date:
                break
            
            prs.append(PullRequest(
                number=pr_data["number"],
                title=pr_data["title"],
                url=pr_data["html_url"],
                author=pr_data["user"]["login"],
                state=pr_data["state"],
                created_at=date_parser.parse(pr_data["created_at"]),
                updated_at=updated_at
            ))
        
        logger.info(f"Found {len(prs)} PRs updated in the last {self.config.days_to_scan} days")
        return prs
    
    def get_pr_reviews(self, pr_number: int) -> list[dict]:
        """Get all reviews for a pull request.
        
        Args:
            pr_number: The PR number.
            
        Returns:
            List of review data dictionaries.
        """
        endpoint = f"/repos/{self.owner}/{self.repo}/pulls/{pr_number}/reviews"
        return self._paginate(endpoint)
    
    def get_pr_review_comments(self, pr_number: int) -> list[dict]:
        """Get all review comments for a pull request.
        
        Args:
            pr_number: The PR number.
            
        Returns:
            List of review comment data dictionaries.
        """
        endpoint = f"/repos/{self.owner}/{self.repo}/pulls/{pr_number}/comments"
        return self._paginate(endpoint)
    
    def get_pr_issue_comments(self, pr_number: int) -> list[dict]:
        """Get issue-level comments for a pull request.
        
        These are top-level comments, not inline review comments.
        
        Args:
            pr_number: The PR number.
            
        Returns:
            List of issue comment data dictionaries.
        """
        endpoint = f"/repos/{self.owner}/{self.repo}/issues/{pr_number}/comments"
        return self._paginate(endpoint)
    
    def _is_copilot_user(self, user_data: dict) -> bool:
        """Check if a user is the Copilot bot.
        
        Args:
            user_data: User data from GitHub API.
            
        Returns:
            True if the user is Copilot bot.
        """
        if not user_data:
            return False
        
        login = user_data.get("login", "").lower()
        user_type = user_data.get("type", "").lower()
        
        # Check for known Copilot bot logins
        if login in COPILOT_BOT_LOGINS:
            return True
        
        # Check for "copilot" in the login name and bot type
        if "copilot" in login and user_type == "bot":
            return True
        
        return False
    
    def get_copilot_comments(self, pr: PullRequest) -> list[CopilotComment]:
        """Get all Copilot comments for a pull request.
        
        Args:
            pr: The PullRequest object.
            
        Returns:
            List of CopilotComment objects.
        """
        copilot_comments = []
        
        # Get inline review comments
        review_comments = self.get_pr_review_comments(pr.number)
        for comment in review_comments:
            if self._is_copilot_user(comment.get("user")):
                # Get line number - prefer 'line' (new side), fallback to 'original_line'
                line_num = comment.get("line") or comment.get("original_line")
                copilot_comments.append(CopilotComment(
                    pr_number=pr.number,
                    pr_title=pr.title,
                    pr_url=pr.url,
                    pr_author=pr.author,
                    comment_id=comment["id"],
                    comment_body=comment["body"],
                    comment_url=comment["html_url"],
                    file_path=comment.get("path"),
                    diff_hunk=comment.get("diff_hunk"),
                    line_number=line_num,
                    created_at=date_parser.parse(comment["created_at"])
                ))
        
        # Get top-level issue comments (like the "Pull request overview")
        issue_comments = self.get_pr_issue_comments(pr.number)
        for comment in issue_comments:
            if self._is_copilot_user(comment.get("user")):
                copilot_comments.append(CopilotComment(
                    pr_number=pr.number,
                    pr_title=pr.title,
                    pr_url=pr.url,
                    pr_author=pr.author,
                    comment_id=comment["id"],
                    comment_body=comment["body"],
                    comment_url=comment["html_url"],
                    file_path=None,
                    diff_hunk=None,
                    line_number=None,
                    created_at=date_parser.parse(comment["created_at"])
                ))
        
        logger.debug(f"PR #{pr.number}: Found {len(copilot_comments)} Copilot comments")
        return copilot_comments
    
    def scan_all_prs_for_copilot_comments(self) -> list[CopilotComment]:
        """Scan all recent PRs for Copilot comments.
        
        Returns:
            List of all CopilotComment objects found.
        """
        all_comments = []
        prs = self.get_pull_requests(state="all")
        
        for pr in prs:
            try:
                comments = self.get_copilot_comments(pr)
                all_comments.extend(comments)
            except Exception as e:
                logger.error(f"Error fetching comments for PR #{pr.number}: {e}")
                continue
        
        logger.info(f"Total Copilot comments found: {len(all_comments)}")
        return all_comments
