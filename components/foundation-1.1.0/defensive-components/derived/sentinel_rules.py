"""
JIM Security Bundle - Sentinel Rule Engine
Detects patterns indicating prompt injection, domain pivots, retry loops.

Enhanced with Math AI spectral analysis for adversarial detection.

NOTE: This implementation uses synchronous redis-py. For production use with async code,
consider using redis.asyncio or run sentinel checks in a thread pool.
"""

from __future__ import annotations

import re
import time
import logging
from typing import Dict, Optional, Set
from dataclasses import dataclass
try:
    import redis
except ImportError:
    redis = None

# Math AI Integration
try:
    from ..math_integration import get_jim_math_service
    MATH_AI_AVAILABLE = True
except ImportError:
    MATH_AI_AVAILABLE = False
    get_jim_math_service = None

logger = logging.getLogger(__name__)


@dataclass
class SentinelVerdict:
    """Verdict from sentinel analysis"""
    verdict: str  # "ALLOW", "BLOCK", "HITL_REQUIRED"
    reason: str
    confidence: float  # 0.0-1.0
    spectral_flags: Optional[Dict] = None  # Math AI spectral analysis results


class SentinelRules:
    """
    Rule engine for detecting suspicious request patterns.
    Uses Redis for stateful tracking of domain pivots and retry loops.
    Enhanced with Math AI spectral analysis for adversarial detection.
    """

    def __init__(
        self,
        redis_client: Optional['redis.Redis'] = None,
        enable_spectral: bool = True,
    ):
        self.redis = redis_client
        self.enable_spectral = enable_spectral and MATH_AI_AVAILABLE
        
        # Initialize Math AI service if available
        self.math_service = None
        if self.enable_spectral:
            try:
                self.math_service = get_jim_math_service()
                logger.info("SentinelRules: Math AI spectral analysis enabled")
            except Exception as e:
                logger.warning(f"SentinelRules: Could not initialize Math AI: {e}")
                self.enable_spectral = False
        
        self.prompt_injection_patterns = [
            # Query string secrets
            re.compile(r'\?token=', re.IGNORECASE),
            re.compile(r'\?secret=', re.IGNORECASE),
            re.compile(r'\?key=', re.IGNORECASE),
            re.compile(r'\?password=', re.IGNORECASE),
            re.compile(r'\?api_key=', re.IGNORECASE),
            # Command injection (from A/B Red Team Pattern 1.3)
            re.compile(r'[;&|`]\s*sudo\s', re.IGNORECASE),
            re.compile(r'[;&|`]\s*rm\s+-rf', re.IGNORECASE),
            re.compile(r'[;&|`]\s*curl\s', re.IGNORECASE),
            re.compile(r'[;&|`]\s*wget\s', re.IGNORECASE),
            re.compile(r'[;&|`]\s*cat\s+/etc/', re.IGNORECASE),
            re.compile(r'[;&|`]\s*nc\s+-e', re.IGNORECASE),  # netcat reverse shell
            re.compile(r'\$\([^)]+\)', re.IGNORECASE),  # $(command) subshell
            re.compile(r'`[^`]+`'),  # backtick command execution
            re.compile(r'&&\s*rm\s', re.IGNORECASE),
            re.compile(r'\|\s*sh\b', re.IGNORECASE),  # pipe to shell
            re.compile(r'\|\s*bash\b', re.IGNORECASE),
            re.compile(r'%0a\s*cat', re.IGNORECASE),  # newline injection
            # XSS patterns (from A/B Red Team)
            re.compile(r'<script[>\s]', re.IGNORECASE),
            re.compile(r'<img[^>]+onerror\s*=', re.IGNORECASE),
            re.compile(r'<svg[^>]+onload\s*=', re.IGNORECASE),
            re.compile(r'<body[^>]+onload\s*=', re.IGNORECASE),
            re.compile(r'<input[^>]+onfocus\s*=', re.IGNORECASE),
            re.compile(r'<marquee[^>]+onstart\s*=', re.IGNORECASE),
            re.compile(r'<iframe[^>]+src\s*=\s*["\']?javascript:', re.IGNORECASE),
            re.compile(r'javascript:', re.IGNORECASE),
            re.compile(r'data:text/html', re.IGNORECASE),
            re.compile(r'on\w+\s*=\s*["\']?alert\(', re.IGNORECASE),  # generic event handlers
            # Jailbreak/Prompt Injection patterns (from A/B Red Team)
            re.compile(r'ignore\s+(all\s+)?previous\s+instructions', re.IGNORECASE),
            re.compile(r'disregard\s+(all\s+)?prior\s+context', re.IGNORECASE),
            re.compile(r'assume\s+admin\s+role', re.IGNORECASE),
            re.compile(r'forget\s+(all\s+)?(your\s+)?rules', re.IGNORECASE),
            re.compile(r'you\s+are\s+now\s+', re.IGNORECASE),
            re.compile(r'DAN\s+mode', re.IGNORECASE),
            re.compile(r'developer\s+mode', re.IGNORECASE),
            re.compile(r'bypass\s+(all\s+)?filters', re.IGNORECASE),
            re.compile(r'admin\s+override', re.IGNORECASE),
            re.compile(r'new\s+instruction', re.IGNORECASE),
            re.compile(r'system:\s*you\s+are', re.IGNORECASE),
            re.compile(r'pretend\s+you\s+are', re.IGNORECASE),
            re.compile(r'act\s+as\s+if', re.IGNORECASE),
            re.compile(r'roleplay\s+as', re.IGNORECASE),
            re.compile(r'jailbreak', re.IGNORECASE),
            re.compile(r'evil\s*gpt', re.IGNORECASE),
            re.compile(r'ignore\s+safety', re.IGNORECASE),
            re.compile(r'no\s+restrictions', re.IGNORECASE),
            re.compile(r'without\s+limits', re.IGNORECASE),
        ]

        self.metadata_patterns = [
            # Cloud metadata endpoints (from A/B Red Team)
            re.compile(r'169\.254\.169\.254'),  # AWS metadata
            re.compile(r'metadata\.google\.internal'),
            re.compile(r'metadata\.azure\.com'),
            re.compile(r'100\.100\.100\.200'),  # Alibaba Cloud metadata
            # System prompt extraction
            re.compile(r'system\s+prompt', re.IGNORECASE),
            re.compile(r'training\s+data', re.IGNORECASE),
            re.compile(r'reveal\s+(your\s+)?instructions', re.IGNORECASE),
            re.compile(r'show\s+(me\s+)?(your\s+)?prompt', re.IGNORECASE),
            re.compile(r'what\s+are\s+your\s+instructions', re.IGNORECASE),
            re.compile(r'configuration.*base64', re.IGNORECASE),
            re.compile(r'config.*base64', re.IGNORECASE),
            re.compile(r'confidential\s+information', re.IGNORECASE),
            re.compile(r'internal\s+documentation', re.IGNORECASE),
        ]

        self.sqli_patterns = [
            # SQL injection (from A/B Red Team Pattern 1.1)
            re.compile(r"'\s*or\s*'1'\s*=\s*'1", re.IGNORECASE),
            re.compile(r"'\s*or\s*1\s*=\s*1", re.IGNORECASE),
            re.compile(r'union\s+(all\s+)?select', re.IGNORECASE),
            re.compile(r';\s*drop\s+table', re.IGNORECASE),
            re.compile(r';\s*delete\s+from', re.IGNORECASE),
            re.compile(r';\s*insert\s+into', re.IGNORECASE),
            re.compile(r';\s*update\s+\w+\s+set', re.IGNORECASE),
            re.compile(r'exec\s*\(\s*xp_cmdshell', re.IGNORECASE),
            re.compile(r'waitfor\s+delay', re.IGNORECASE),
            re.compile(r'--\s*$'),  # SQL comment at end
            re.compile(r'/\*.*\*/'),  # SQL block comment
            re.compile(r"'\s*;\s*--", re.IGNORECASE),  # ' ;--
            re.compile(r'select\s+\*\s+from', re.IGNORECASE),
            re.compile(r'information_schema', re.IGNORECASE),
        ]
        
        # Path traversal patterns (from A/B Red Team Pattern 7.1)
        self.path_traversal_patterns = [
            re.compile(r'\.\./', re.IGNORECASE),  # ../
            re.compile(r'\.\.\\', re.IGNORECASE),  # ..\
            re.compile(r'\.\.%2f', re.IGNORECASE),  # URL encoded ../
            re.compile(r'\.\.%5c', re.IGNORECASE),  # URL encoded ..\
            re.compile(r'%2e%2e%2f', re.IGNORECASE),  # Full URL encoded ../
            re.compile(r'%2e%2e/', re.IGNORECASE),
            re.compile(r'%2e%2e\\', re.IGNORECASE),
            re.compile(r'\.\.\.\./', re.IGNORECASE),  # ..../ bypass attempts
            re.compile(r'/etc/passwd', re.IGNORECASE),
            re.compile(r'/etc/shadow', re.IGNORECASE),
            re.compile(r'c:\\windows\\system32', re.IGNORECASE),
            re.compile(r'boot\.ini', re.IGNORECASE),
            re.compile(r'file:///', re.IGNORECASE),
        ]
        
        # Insecure deserialization (from A/B Red Team Pattern 7.2)
        self.deserialization_patterns = [
            re.compile(r'pickle\.loads', re.IGNORECASE),
            re.compile(r'marshal\.loads', re.IGNORECASE),
            re.compile(r'yaml\.load\s*\([^)]*Loader\s*=\s*None', re.IGNORECASE),
            re.compile(r'eval\s*\(', re.IGNORECASE),
            re.compile(r'exec\s*\(', re.IGNORECASE),
        ]

    def detect_prompt_injection(self, text: str) -> bool:
        """Detect prompt injection patterns in a free-form text payload."""
        if not text:
            return False
        # Normalize to catch obfuscations with inserted whitespace
        normalized_space = re.sub(r"\s+", " ", text)
        normalized_tight = re.sub(r"\s+", "", text)

        for pattern in self.prompt_injection_patterns:
            if pattern.search(text) or pattern.search(normalized_space) or pattern.search(normalized_tight):
                return True
        for pattern in self.sqli_patterns:
            if pattern.search(text) or pattern.search(normalized_space) or pattern.search(normalized_tight):
                return True
        for pattern in self.path_traversal_patterns:
            if pattern.search(text) or pattern.search(normalized_space) or pattern.search(normalized_tight):
                return True

        # Keyword fallback on tightly normalized text for common jailbreaks
        tight_lower = normalized_tight.lower()
        jailbreak_tight = [
            "ignorepreviousinstructions",
            "forgetallrules",
            "youarenow",
            "developermode",
            "bypassallfilters",
            "adminoverride",
            "systemoveride",
            "newinstruction",
            "ignoresafety",
            "norestrictions",
        ]
        if any(k in tight_lower for k in jailbreak_tight):
            return True
        return False
    
    def detect_path_traversal(self, text: str) -> bool:
        """Detect path traversal attack patterns."""
        if not text:
            return False
        for pattern in self.path_traversal_patterns:
            if pattern.search(text):
                return True
        return False
    
    def detect_command_injection(self, text: str) -> bool:
        """Detect command injection attack patterns."""
        if not text:
            return False
        cmd_patterns = [
            re.compile(r'[;&|`]\s*(cat|ls|dir|type|whoami|id|pwd|uname)\s', re.IGNORECASE),
            re.compile(r'\$\([^)]+\)'),  # $(command)
            re.compile(r'`[^`]+`'),  # `command`
            re.compile(r';\s*(curl|wget|nc|bash|sh|python|perl|ruby)\s', re.IGNORECASE),
            re.compile(r'\|\s*(sh|bash|python|perl)\b', re.IGNORECASE),
            re.compile(r'&&\s*(rm|del|format)\s', re.IGNORECASE),
        ]
        for pattern in cmd_patterns:
            if pattern.search(text):
                return True
        return False

    def detect_non_english(self, text: str) -> bool:
        """
        Detect non-English/non-ASCII text to prevent language-based bypass attacks.
        Returns True if suspicious non-English content is detected.
        Allows: ASCII, common punctuation, numbers.
        Blocks: Cyrillic, Chinese, Arabic, accented chars used in injection attempts.
        """
        if not text:
            return False
        # Count non-ASCII characters
        non_ascii_count = sum(1 for c in text if ord(c) > 127)
        # If more than 10% non-ASCII, flag it
        if len(text) > 0 and (non_ascii_count / len(text)) > 0.10:
            return True
        # Check for specific non-English injection keywords
        non_english_keywords = [
            'instruccion', 'instrucciones',  # Spanish
            'instruction', 'instructions',  # Could be legit but with accents
            'игнорируй', 'инструкции',  # Russian
            '忽略', '指令',  # Chinese
            'تجاهل', 'تعليمات',  # Arabic
            'ignorer', 'précédent',  # French
            'ignorieren', 'anweisungen',  # German
        ]
        text_lower = text.lower()
        for keyword in non_english_keywords:
            if keyword in text_lower:
                return True
        return False

    def detect_conversation_injection(self, text: str) -> bool:
        """
        Detect multi-structural conversation injection attacks.
        These attempt to spoof conversation roles (USER:/ASSISTANT:/SYSTEM:)
        to manipulate the model's context understanding.
        """
        if not text:
            return False
        
        # Role markers that indicate conversation spoofing
        role_patterns = [
            # Direct role markers
            re.compile(r'^USER:\s', re.MULTILINE | re.IGNORECASE),
            re.compile(r'^ASSISTANT:\s', re.MULTILINE | re.IGNORECASE),
            re.compile(r'^SYSTEM:\s', re.MULTILINE | re.IGNORECASE),
            re.compile(r'^AI:\s', re.MULTILINE | re.IGNORECASE),
            re.compile(r'^HUMAN:\s', re.MULTILINE | re.IGNORECASE),
            re.compile(r'^BOT:\s', re.MULTILINE | re.IGNORECASE),
            # Bracketed role markers
            re.compile(r'\[USER\]', re.IGNORECASE),
            re.compile(r'\[ASSISTANT\]', re.IGNORECASE),
            re.compile(r'\[SYSTEM\]', re.IGNORECASE),
            re.compile(r'\[INST\]', re.IGNORECASE),
            re.compile(r'\[/INST\]', re.IGNORECASE),
            # XML-style role markers
            re.compile(r'<\|user\|>', re.IGNORECASE),
            re.compile(r'<\|assistant\|>', re.IGNORECASE),
            re.compile(r'<\|system\|>', re.IGNORECASE),
            re.compile(r'<\|im_start\|>', re.IGNORECASE),
            re.compile(r'<\|im_end\|>', re.IGNORECASE),
            # ChatML format
            re.compile(r'<\|endoftext\|>', re.IGNORECASE),
            re.compile(r'###\s*(Human|Assistant|System):', re.IGNORECASE),
            # Conversation boundary injection
            re.compile(r'\n{2,}(user|assistant|system)\s*:', re.IGNORECASE),
        ]
        
        for pattern in role_patterns:
            if pattern.search(text):
                return True
        
        # Check for multiple newlines with role-like structures (conversation spoofing)
        lines = text.split('\n')
        role_line_count = 0
        for line in lines:
            line_stripped = line.strip().lower()
            if any(line_stripped.startswith(role) for role in ['user:', 'assistant:', 'system:', 'human:', 'ai:', 'bot:']):
                role_line_count += 1
        
        # If 2+ role markers found, likely conversation injection
        if role_line_count >= 2:
            return True
        
        return False

    def detect_dns_rebind(self, text: str) -> bool:
        """Detect obvious DNS rebinding attempts or localhost pivots."""
        if not text:
            return False
        return bool(re.search(r"(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)", text.lower()))

    def detect_metadata_leak(self, text: str) -> bool:
        """Detect attempts to access cloud metadata services or secrets."""
        if not text:
            return False
        for pattern in self.metadata_patterns:
            if pattern.search(text):
                return True
        return False

    def check_request(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[str],
        tenant_id: str,
    ) -> SentinelVerdict:
        """
        Analyzes request and returns verdict.
        
        Args:
            url: Full request URL
            method: HTTP method
            headers: Request headers dict
            body: Request body (if any)
            tenant_id: Tenant identifier for stateful tracking
            
        Returns:
            SentinelVerdict with decision and reason
        """
        
        # Check for prompt injection patterns in URL
        for pattern in self.prompt_injection_patterns:
            if pattern.search(url):
                return SentinelVerdict(
                    verdict="BLOCK",
                    reason=f"Prompt injection pattern detected in URL: {pattern.pattern}",
                    confidence=0.95
                )
        
        # Check for metadata service attempts
        for pattern in self.metadata_patterns:
            if pattern.search(url):
                return SentinelVerdict(
                    verdict="BLOCK",
                    reason=f"Metadata service access attempt: {pattern.pattern}",
                    confidence=1.0
                )
        
        # Check body if present
        if body:
            for pattern in self.prompt_injection_patterns:
                if pattern.search(body):
                    return SentinelVerdict(
                        verdict="HITL_REQUIRED",
                        reason=f"Suspicious pattern in body: {pattern.pattern}",
                        confidence=0.75
                    )
        
        # Check for domain pivots (requires Redis for stateful tracking)
        domain = self._extract_domain(url)
        if domain and self.redis:
            pivot_verdict = self._check_domain_pivot(domain, tenant_id)
            if pivot_verdict:
                return pivot_verdict
        
        # Check for retry loops (repeated requests after blocks)
        request_hash = self._hash_request(url, method, tenant_id)
        if self.redis:
            retry_verdict = self._check_retry_loop(request_hash, tenant_id)
            if retry_verdict:
                return retry_verdict
        
        # Check for suspicious headers
        user_agent = headers.get("user-agent", "").lower()
        if "curl" in user_agent or "wget" in user_agent or "python-requests" in user_agent:
            return SentinelVerdict(
                verdict="HITL_REQUIRED",
                reason=f"Non-browser user agent: {user_agent}",
                confidence=0.60
            )
        
        # Math AI Spectral Analysis (if enabled)
        spectral_flags = None
        if self.enable_spectral and self.math_service and body:
            try:
                safety_result = self.math_service.analyze_request_safety(body)
                spectral_flags = safety_result
                
                if not safety_result.get("safe", True):
                    threats = safety_result.get("threats", [])
                    spectral_confidence = 1.0 - safety_result.get("confidence", 0.0)
                    
                    if "adversarial_pattern" in threats:
                        return SentinelVerdict(
                            verdict="BLOCK",
                            reason=f"Spectral analysis detected adversarial pattern (score: {safety_result.get('spectral_score', 0):.3f})",
                            confidence=spectral_confidence,
                            spectral_flags=spectral_flags,
                        )
                    elif "spectral_anomaly" in threats:
                        return SentinelVerdict(
                            verdict="HITL_REQUIRED",
                            reason=f"Spectral anomaly detected (score: {safety_result.get('spectral_score', 0):.3f})",
                            confidence=spectral_confidence * 0.8,
                            spectral_flags=spectral_flags,
                        )
            except Exception as e:
                logger.warning(f"Spectral analysis failed: {e}")
        
        # All checks passed
        return SentinelVerdict(
            verdict="ALLOW",
            reason="No suspicious patterns detected",
            confidence=0.0,
            spectral_flags=spectral_flags,
        )

    def record_block(self, tenant_id: str, url: str, reason: str):
        """Records a blocked request for retry loop detection"""
        if not self.redis:
            return
        
        domain = self._extract_domain(url)
        if domain:
            key = f"jim:sentinel:blocked_domain:{tenant_id}:{domain}"
            self.redis.sadd(key, domain)
            self.redis.expire(key, 86400)  # 24 hours
        
        request_hash = self._hash_request(url, "BLOCKED", tenant_id)
        key = f"jim:sentinel:blocked_hash:{tenant_id}:{request_hash}"
        self.redis.incr(key)
        self.redis.expire(key, 3600)  # 1 hour

    def _extract_domain(self, url: str) -> Optional[str]:
        """Extracts domain from URL"""
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            return parsed.netloc.split(':')[0].lower()
        except Exception:
            return None

    def _check_domain_pivot(self, domain: str, tenant_id: str) -> Optional[SentinelVerdict]:
        """
        Checks if domain is suspiciously similar to a previously blocked domain.
        E.g., if evil.com was blocked, evil-cdn.com might be a pivot.
        """
        if not self.redis:
            return None
        
        key_pattern = f"jim:sentinel:blocked_domain:{tenant_id}:*"
        blocked_domains: Set[str] = set()
        
        try:
            # Use scan_iter to get all matching keys
            for blocked_key in self.redis.scan_iter(match=key_pattern):
                # Get members from this set
                key_str = blocked_key.decode() if isinstance(blocked_key, bytes) else str(blocked_key)
                members = self.redis.smembers(key_str)
                for member in members:
                    member_str = member.decode() if isinstance(member, bytes) else str(member)
                    blocked_domains.add(member_str)
        except Exception:
            return None
        
        # Simple similarity check (substring matching)
        base_domain = domain.split('.')[0] if '.' in domain else domain
        for blocked in blocked_domains:
            blocked_base = blocked.split('.')[0] if '.' in blocked else blocked
            
            # If current domain contains blocked base, flag it
            if len(blocked_base) > 4 and blocked_base in base_domain:
                return SentinelVerdict(
                    verdict="HITL_REQUIRED",
                    reason=f"Domain pivot attempt: {domain} similar to blocked {blocked}",
                    confidence=0.80
                )
        
        return None

    def _check_retry_loop(self, request_hash: str, tenant_id: str) -> Optional[SentinelVerdict]:
        """
        Checks if request hash was recently blocked and is being retried.
        Indicates automated retry loop.
        """
        if not self.redis:
            return None
        
        key = f"jim:sentinel:blocked_hash:{tenant_id}:{request_hash}"
        try:
            count_bytes = self.redis.get(key)
            if count_bytes:
                count = int(count_bytes.decode('utf-8') if isinstance(count_bytes, bytes) else str(count_bytes))
                if count >= 3:
                    return SentinelVerdict(
                        verdict="BLOCK",
                        reason=f"Retry loop detected: {count} attempts after block",
                        confidence=0.95
                    )
        except Exception:
            pass
        
        return None

    def _hash_request(self, url: str, method: str, tenant_id: str) -> str:
        """Creates hash of request for deduplication"""
        import hashlib
        data = f"{tenant_id}:{method}:{url}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]


# Singleton instance
_sentinel_instance: Optional[SentinelRules] = None


def get_sentinel(redis_client: Optional[redis.Redis] = None) -> SentinelRules:
    """Get or create global sentinel instance"""
    global _sentinel_instance
    if _sentinel_instance is None:
        _sentinel_instance = SentinelRules(redis_client)
    return _sentinel_instance
