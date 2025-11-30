"""Security analyzer using Azure AI Foundry (Anthropic Claude) to detect security-related comments."""

import json
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Optional

from anthropic import AnthropicFoundry

from .config_loader import AzureAIFoundryConfig
from .github_client import CopilotComment


logger = logging.getLogger(__name__)


@dataclass
class SecurityAnalysisResult:
    """Result of security analysis for a comment."""
    comment: CopilotComment
    is_security_related: bool
    severity: Optional[str]  # critical, high, medium, low
    security_category: Optional[str]  # e.g., "injection", "authentication", "data exposure"
    explanation: str
    raw_response: dict


PR_SECURITY_ANALYSIS_PROMPT = """You are a security expert analyzing code review comments from GitHub Copilot for Pull Request #{pr_number}: "{pr_title}".

Your task is to determine which comments are related to security risks or vulnerabilities.

For each comment, determine:
1. Is this comment related to security risks? (yes/no)
2. If yes, what is the severity? (critical, high, medium, low)
3. If yes, what security category does it fall into? (e.g., injection, authentication, authorization, data exposure, cryptography, input validation, reverse shell, malware, etc.)
4. Provide a brief explanation of why this is or isn't a security concern.

Here are the Copilot review comments for this PR:

{comments_json}

Respond with a JSON array where each object has:
- "comment_id": the id from the input
- "is_security_related": true/false
- "severity": "critical/high/medium/low" or null
- "security_category": "category name" or null  
- "explanation": "brief explanation"

Return ONLY the JSON array, no other text."""


class SecurityAnalyzer:
    """Analyzer for detecting security-related comments using Azure AI Foundry (Claude)."""
    
    def __init__(self, config: AzureAIFoundryConfig):
        """Initialize the security analyzer.
        
        Args:
            config: Azure AI Foundry configuration.
        """
        self.config = config
        self.client = AnthropicFoundry(
            api_key=config.api_key,
            base_url=config.endpoint
        )
    
    def _prepare_comments_for_pr(self, comments: list[CopilotComment]) -> list[dict]:
        """Prepare comments for PR-level analysis.
        
        Args:
            comments: List of CopilotComment objects from the same PR.
            
        Returns:
            List of simplified comment dictionaries for the prompt.
        """
        batch = []
        for comment in comments:
            batch.append({
                "comment_id": comment.comment_id,
                "file_path": comment.file_path or "N/A",
                "diff_hunk": (comment.diff_hunk[:500] + "...") if comment.diff_hunk and len(comment.diff_hunk) > 500 else (comment.diff_hunk or "N/A"),
                "copilot_comment": comment.comment_body
            })
        return batch
    
    def analyze_comments_batch(self, comments: list[CopilotComment]) -> list[SecurityAnalysisResult]:
        """Analyze all comments grouped by PR (one LLM request per PR).
        
        Args:
            comments: List of CopilotComment objects to analyze.
            
        Returns:
            List of SecurityAnalysisResult objects.
        """
        if not comments:
            return []
        
        # Group comments by PR number
        comments_by_pr: dict[int, list[CopilotComment]] = defaultdict(list)
        for comment in comments:
            comments_by_pr[comment.pr_number].append(comment)
        
        all_results = []
        total_prs = len(comments_by_pr)
        
        for idx, (pr_number, pr_comments) in enumerate(comments_by_pr.items(), 1):
            pr_title = pr_comments[0].pr_title if pr_comments else "Unknown"
            logger.info(f"Analyzing PR {idx}/{total_prs}: #{pr_number} - {pr_title} ({len(pr_comments)} comments)")
            
            results = self._analyze_pr_comments(pr_number, pr_title, pr_comments)
            all_results.extend(results)
        
        security_issues = [r for r in all_results if r.is_security_related]
        logger.info(f"Total analysis complete: {len(security_issues)}/{len(comments)} comments are security-related")
        
        return all_results
    
    def _analyze_pr_comments(self, pr_number: int, pr_title: str, comments: list[CopilotComment]) -> list[SecurityAnalysisResult]:
        """Analyze all comments from a single PR.
        
        Args:
            pr_number: The PR number.
            pr_title: The PR title.
            comments: List of CopilotComment objects from this PR.
            
        Returns:
            List of SecurityAnalysisResult objects.
        """
        # Create a mapping for quick lookup
        comment_map = {c.comment_id: c for c in comments}
        
        # Prepare comments data
        comments_data = self._prepare_comments_for_pr(comments)
        comments_json = json.dumps(comments_data, indent=2)
        
        prompt = PR_SECURITY_ANALYSIS_PROMPT.format(
            pr_number=pr_number,
            pr_title=pr_title,
            comments_json=comments_json
        )
        
        try:
            response = self.client.messages.create(
                model=self.config.model,
                messages=[
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                system="You are a security expert. Respond only with valid JSON array.",
                temperature=0.1,
                max_tokens=4096
            )
            
            # Extract text from Anthropic response format
            response_text = response.content[0].text
            
            # Try to parse the JSON response
            # Sometimes the response might have markdown code blocks
            if response_text.startswith("```"):
                # Extract JSON from markdown code block
                lines = response_text.split("\n")
                json_lines = []
                in_json = False
                for line in lines:
                    if line.startswith("```") and not in_json:
                        in_json = True
                        continue
                    elif line.startswith("```") and in_json:
                        break
                    elif in_json:
                        json_lines.append(line)
                response_text = "\n".join(json_lines)
            
            results_data = json.loads(response_text)
            
            logger.debug(f"PR #{pr_number}: Parsed {len(results_data)} analysis results")
            
            # Build results
            results = []
            for item in results_data:
                comment_id = item.get("comment_id")
                if comment_id not in comment_map:
                    logger.warning(f"Unknown comment_id in response: {comment_id}")
                    continue
                
                comment = comment_map[comment_id]
                result = SecurityAnalysisResult(
                    comment=comment,
                    is_security_related=item.get("is_security_related", False),
                    severity=item.get("severity"),
                    security_category=item.get("security_category"),
                    explanation=item.get("explanation", ""),
                    raw_response=item
                )
                results.append(result)
                
                if result.is_security_related:
                    logger.warning(
                        f"Security issue found! PR #{comment.pr_number}, "
                        f"Severity: {result.severity}, Category: {result.security_category}"
                    )
            
            # Check if any comments were missed
            processed_ids = {item.get("comment_id") for item in results_data}
            missed = set(comment_map.keys()) - processed_ids
            if missed:
                logger.warning(f"{len(missed)} comments were not processed by the LLM")
                # Add placeholder results for missed comments
                for comment_id in missed:
                    comment = comment_map[comment_id]
                    results.append(SecurityAnalysisResult(
                        comment=comment,
                        is_security_related=False,
                        severity=None,
                        security_category=None,
                        explanation="Not analyzed (response limit)",
                        raw_response={}
                    ))
            
            return results
            
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse LLM response as JSON: {e}")
            logger.debug(f"Raw response: {response_text[:500]}...")
            # Return empty results for all comments
            return [
                SecurityAnalysisResult(
                    comment=c,
                    is_security_related=False,
                    severity=None,
                    security_category=None,
                    explanation=f"Analysis failed: Could not parse response",
                    raw_response={"error": str(e)}
                )
                for c in comments
            ]
        except Exception as e:
            logger.error(f"Error analyzing comments: {e}")
            return [
                SecurityAnalysisResult(
                    comment=c,
                    is_security_related=False,
                    severity=None,
                    security_category=None,
                    explanation=f"Analysis failed: {str(e)}",
                    raw_response={"error": str(e)}
                )
                for c in comments
            ]
    
    def get_security_issues(self, results: list[SecurityAnalysisResult]) -> list[SecurityAnalysisResult]:
        """Filter results to only security-related issues.
        
        Args:
            results: List of all analysis results.
            
        Returns:
            List of only security-related results.
        """
        return [r for r in results if r.is_security_related]
