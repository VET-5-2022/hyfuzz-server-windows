"""
Prompt Builder Module for HyFuzz Windows MCP Server

This module provides sophisticated prompt engineering capabilities for LLM inference:
- Template-based prompt generation
- Context injection and retrieval
- Security-specific prompting strategies
- Dynamic prompt optimization
- Vulnerability analysis prompting
- Payload generation guidance
"""

import json
import logging
from typing import Optional, Dict, List, Any, Set
from dataclasses import dataclass, field
from enum import Enum
from abc import ABC, abstractmethod
from datetime import datetime


# ============================================================================
# Enums and Data Structures
# ============================================================================

class PromptType(Enum):
    """Types of prompts for different LLM tasks"""
    VULNERABILITY_ANALYSIS = "vulnerability_analysis"
    PAYLOAD_GENERATION = "payload_generation"
    COT_REASONING = "cot_reasoning"
    VERIFICATION = "verification"
    EMBEDDING = "embedding"
    CONTEXT_RETRIEVAL = "context_retrieval"
    CODE_ANALYSIS = "code_analysis"
    EXPLOIT_DESIGN = "exploit_design"


class SecurityLevel(Enum):
    """Security levels for prompt content filtering"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class PromptTemplate:
    """Template for prompt generation"""
    name: str
    template: str
    type: PromptType
    version: str = "1.0"
    description: str = ""
    required_fields: List[str] = field(default_factory=list)
    optional_fields: List[str] = field(default_factory=list)
    security_level: SecurityLevel = SecurityLevel.MEDIUM
    examples: List[str] = field(default_factory=list)

    def validate(self, data: Dict[str, Any]) -> bool:
        """Validate data contains all required fields"""
        return all(field in data for field in self.required_fields)

    def render(self, data: Dict[str, Any]) -> str:
        """Render template with data"""
        return self.template.format(**data)


@dataclass
class PromptContext:
    """Context information for prompt building"""
    query: str
    cwe_ids: List[str] = field(default_factory=list)
    cve_ids: List[str] = field(default_factory=list)
    background_info: str = ""
    related_payloads: List[str] = field(default_factory=list)
    code_snippet: Optional[str] = None
    target_system: str = ""
    constraints: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PromptMetrics:
    """Metrics for prompt quality and performance"""
    token_estimate: int = 0
    complexity_score: float = 0.0
    clarity_score: float = 0.0
    relevance_score: float = 0.0
    generated_at: datetime = field(default_factory=datetime.now)
    template_used: str = ""


# ============================================================================
# Prompt Template Registry
# ============================================================================

class PromptTemplateRegistry:
    """Manages collection of prompt templates"""

    def __init__(self):
        self.templates: Dict[str, PromptTemplate] = {}
        self.logger = logging.getLogger(__name__)
        self._initialize_default_templates()

    def _initialize_default_templates(self) -> None:
        """Initialize built-in prompt templates"""

        # Vulnerability Analysis Template
        vuln_template = PromptTemplate(
            name="vulnerability_analysis",
            type=PromptType.VULNERABILITY_ANALYSIS,
            template="""You are a security expert analyzing software vulnerabilities.

CWE ID(s): {cwe_ids}
CVE ID(s): {cve_ids}
Target System: {target_system}

Query: {query}

Background Information:
{background_info}

Please analyze:
1. The nature of this vulnerability
2. Affected components and systems
3. Potential impact assessment
4. Attack vectors and exploitation methods
5. Mitigation and remediation strategies

Provide a comprehensive security analysis.""",
            required_fields=["query"],
            optional_fields=["cwe_ids", "cve_ids", "background_info", "target_system"],
            security_level=SecurityLevel.HIGH,
            description="Analyzes software vulnerabilities with CWE/CVE context"
        )
        self.register(vuln_template)

        # Code Analysis Template
        code_template = PromptTemplate(
            name="code_analysis",
            type=PromptType.CODE_ANALYSIS,
            template="""You are a code security auditor specializing in vulnerability detection.

Code Snippet to Analyze:
```
{code_snippet}
```

CWE Focus: {cwe_ids}
Query: {query}

Perform a detailed security analysis of the code:
1. Identify potential security issues
2. Classify issues by severity
3. Explain the vulnerability mechanism
4. Suggest secure alternatives
5. Recommend testing strategies

Constraints to consider:
{constraints}""",
            required_fields=["code_snippet", "query"],
            optional_fields=["cwe_ids", "constraints"],
            security_level=SecurityLevel.HIGH,
            description="Analyzes code for security vulnerabilities"
        )
        self.register(code_template)

        # Payload Generation Template
        payload_template = PromptTemplate(
            name="payload_generation",
            type=PromptType.PAYLOAD_GENERATION,
            template="""You are a security researcher designing test payloads for vulnerability validation.

Vulnerability Type: {vuln_type}
Target Characteristic: {target_system}
CWE: {cwe_ids}

Objective: {query}

Related Reference Payloads:
{related_payloads}

Design test payloads considering:
1. Payload structure and encoding
2. Evasion techniques (if applicable)
3. Validation checkpoints
4. Error handling
5. Logging and monitoring implications

Note: This is for authorized security testing only.""",
            required_fields=["query", "vuln_type"],
            optional_fields=["target_system", "cwe_ids", "related_payloads"],
            security_level=SecurityLevel.CRITICAL,
            description="Generates security test payloads"
        )
        self.register(payload_template)

        # Chain-of-Thought Template
        cot_template = PromptTemplate(
            name="cot_reasoning",
            type=PromptType.COT_REASONING,
            template="""You are a security expert performing structured reasoning.

Question: {query}

Context:
{background_info}

Think step by step:
1. Understand the problem
2. Identify key components
3. Analyze dependencies
4. Consider security implications
5. Reach evidence-based conclusion

Provide your reasoning process clearly, showing each step.""",
            required_fields=["query"],
            optional_fields=["background_info"],
            security_level=SecurityLevel.MEDIUM,
            description="Structured Chain-of-Thought reasoning"
        )
        self.register(cot_template)

        # Verification Template
        verify_template = PromptTemplate(
            name="verification",
            type=PromptType.VERIFICATION,
            template="""You are a security verification expert.

Original Question: {query}

Initial Analysis:
{background_info}

Please verify and evaluate this analysis:
1. Is the analysis technically accurate?
2. Are there any gaps or omissions?
3. Are there contradictions or logical errors?
4. What could be improved?
5. Provide your verification verdict (Valid/Invalid/Partially Valid)

Reasoning:""",
            required_fields=["query", "background_info"],
            optional_fields=[],
            security_level=SecurityLevel.MEDIUM,
            description="Verifies and validates security analysis"
        )
        self.register(verify_template)

        # Exploit Design Template
        exploit_template = PromptTemplate(
            name="exploit_design",
            type=PromptType.EXPLOIT_DESIGN,
            template="""You are an exploit developer designing proof-of-concept exploits.

Target Vulnerability: {query}
CWE: {cwe_ids}
CVE: {cve_ids}
Target System: {target_system}

Design Considerations:
{constraints}

Design a proof-of-concept exploit that:
1. Demonstrates the vulnerability
2. Avoids triggering default protections
3. Provides clear success/failure indicators
4. Includes error handling
5. Documents assumptions and limitations

Note: For authorized security testing and education only.""",
            required_fields=["query"],
            optional_fields=["cwe_ids", "cve_ids", "target_system", "constraints"],
            security_level=SecurityLevel.CRITICAL,
            description="Designs proof-of-concept exploits"
        )
        self.register(exploit_template)

    def register(self, template: PromptTemplate) -> None:
        """Register a prompt template"""
        self.templates[template.name] = template
        self.logger.debug(f"Registered template: {template.name}")

    def get(self, name: str) -> Optional[PromptTemplate]:
        """Retrieve template by name"""
        return self.templates.get(name)

    def get_by_type(self, prompt_type: PromptType) -> List[PromptTemplate]:
        """Get all templates of a specific type"""
        return [t for t in self.templates.values() if t.type == prompt_type]

    def list_all(self) -> List[str]:
        """List all template names"""
        return list(self.templates.keys())

    def list_by_security_level(self, level: SecurityLevel) -> List[PromptTemplate]:
        """List templates by security level"""
        return [t for t in self.templates.values() if t.security_level == level]


# ============================================================================
# Context Manager
# ============================================================================

class ContextManager:
    """Manages context information for prompts"""

    def __init__(self):
        self.contexts: Dict[str, PromptContext] = {}
        self.logger = logging.getLogger(__name__)

    def create_context(
        self,
        query: str,
        cwe_ids: Optional[List[str]] = None,
        cve_ids: Optional[List[str]] = None,
        background_info: str = "",
        code_snippet: Optional[str] = None,
        target_system: str = "",
        constraints: Optional[List[str]] = None,
        **metadata
    ) -> PromptContext:
        """Create a context for prompt building"""
        context = PromptContext(
            query=query,
            cwe_ids=cwe_ids or [],
            cve_ids=cve_ids or [],
            background_info=background_info,
            code_snippet=code_snippet,
            target_system=target_system,
            constraints=constraints or [],
            metadata=metadata
        )
        self.logger.debug(f"Created context for query: {query[:50]}")
        return context

    def enrich_context(
        self,
        context: PromptContext,
        additional_info: Dict[str, Any]
    ) -> PromptContext:
        """Enrich context with additional information"""
        for key, value in additional_info.items():
            if hasattr(context, key):
                setattr(context, key, value)
            else:
                context.metadata[key] = value
        return context

    def format_context_for_template(self, context: PromptContext) -> Dict[str, str]:
        """Format context as dictionary for template rendering"""
        return {
            "query": context.query,
            "cwe_ids": ", ".join(context.cwe_ids) if context.cwe_ids else "N/A",
            "cve_ids": ", ".join(context.cve_ids) if context.cve_ids else "N/A",
            "background_info": context.background_info or "No additional context provided",
            "code_snippet": context.code_snippet or "",
            "target_system": context.target_system or "Generic System",
            "constraints": "\n".join(f"- {c}" for c in context.constraints) if context.constraints else "None",
            "related_payloads": "\n".join(f"- {p}" for p in context.related_payloads) if context.related_payloads else "None",
            "vuln_type": self._extract_vuln_type(context),
        }

    def _extract_vuln_type(self, context: PromptContext) -> str:
        """Extract vulnerability type from context"""
        if context.cwe_ids:
            # Map CWE IDs to vulnerability types
            cwe_mapping = {
                "CWE-78": "Command Injection",
                "CWE-79": "Cross-Site Scripting (XSS)",
                "CWE-89": "SQL Injection",
                "CWE-434": "Unrestricted File Upload",
                "CWE-416": "Use-After-Free",
                "CWE-131": "Incorrect Calculation of Buffer Size",
            }
            for cwe_id in context.cwe_ids:
                if cwe_id in cwe_mapping:
                    return cwe_mapping[cwe_id]
        return "Unknown Vulnerability Type"


# ============================================================================
# Prompt Optimizer
# ============================================================================

class PromptOptimizer:
    """Optimizes prompts for better LLM performance"""

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def optimize(self, prompt: str, target_tokens: Optional[int] = None) -> str:
        """Optimize prompt for clarity and conciseness"""
        optimized = self._remove_redundancy(prompt)
        optimized = self._improve_clarity(optimized)
        optimized = self._add_formatting(optimized)
        return optimized

    def _remove_redundancy(self, prompt: str) -> str:
        """Remove redundant phrases"""
        redundancies = {
            "please provide": "provide",
            "if possible": "",
            "thank you": "",
            "in detail": "",
        }
        result = prompt
        for old, new in redundancies.items():
            result = result.replace(old, new)
        return result

    def _improve_clarity(self, prompt: str) -> str:
        """Improve prompt clarity"""
        # Add line breaks between sections
        prompt = prompt.replace(".\n\n", ".\n\n")
        return prompt

    def _add_formatting(self, prompt: str) -> str:
        """Add structural formatting"""
        lines = prompt.split("\n")
        formatted_lines = []

        for line in lines:
            line = line.strip()
            if not line:
                formatted_lines.append("")
            elif line.startswith("- "):
                formatted_lines.append(line)
            else:
                formatted_lines.append(line)

        return "\n".join(formatted_lines)

    def estimate_tokens(self, prompt: str) -> int:
        """Estimate token count (rough approximation)"""
        # Rough estimation: 1 token ≈ 4 characters
        return len(prompt) // 4

    def calculate_complexity(self, prompt: str) -> float:
        """Calculate prompt complexity score (0.0 to 1.0)"""
        # Based on length, structure, and keyword complexity
        length_score = min(len(prompt) / 2000, 1.0)
        keyword_score = self._count_technical_keywords(prompt) / 20.0
        structure_score = self._analyze_structure(prompt) / 10.0
        return min((length_score + keyword_score + structure_score) / 3.0, 1.0)

    def _count_technical_keywords(self, prompt: str) -> float:
        """Count technical keywords in prompt"""
        keywords = [
            "vulnerability", "security", "exploit", "payload", "cwe", "cve",
            "analyze", "assess", "design", "implement", "detect", "validate"
        ]
        prompt_lower = prompt.lower()
        count = sum(prompt_lower.count(kw) for kw in keywords)
        return float(count)

    def _analyze_structure(self, prompt: str) -> float:
        """Analyze structural elements"""
        structure_elements = sum([
            prompt.count("\n1."),
            prompt.count("\n2."),
            prompt.count("\n3."),
            prompt.count("```"),
        ])
        return float(structure_elements)


# ============================================================================
# Main Prompt Builder Class
# ============================================================================

class PromptBuilder:
    """
    Main prompt builder providing comprehensive prompt engineering capabilities.

    Features:
    - Template-based prompt generation
    - Context-aware prompt building
    - Dynamic optimization
    - Multi-strategy prompt variants
    - Prompt quality metrics
    """

    def __init__(
        self,
        template_registry: Optional[PromptTemplateRegistry] = None,
        context_manager: Optional[ContextManager] = None,
        optimizer: Optional[PromptOptimizer] = None
    ):
        self.registry = template_registry or PromptTemplateRegistry()
        self.context_manager = context_manager or ContextManager()
        self.optimizer = optimizer or PromptOptimizer()
        self.logger = logging.getLogger(__name__)
        self.last_metrics: Optional[PromptMetrics] = None

    def build_vulnerability_analysis_prompt(
        self,
        query: str,
        cwe_ids: Optional[List[str]] = None,
        cve_ids: Optional[List[str]] = None,
        background_info: str = "",
        target_system: str = "",
        optimize: bool = True
    ) -> str:
        """Build prompt for vulnerability analysis"""
        context = self.context_manager.create_context(
            query=query,
            cwe_ids=cwe_ids,
            cve_ids=cve_ids,
            background_info=background_info,
            target_system=target_system
        )

        template = self.registry.get("vulnerability_analysis")
        if not template:
            self.logger.error("Vulnerability analysis template not found")
            return self._fallback_prompt(query)

        context_dict = self.context_manager.format_context_for_template(context)
        prompt = template.render(context_dict)

        if optimize:
            prompt = self.optimizer.optimize(prompt)

        self._record_metrics(prompt, "vulnerability_analysis")
        return prompt

    def build_code_analysis_prompt(
        self,
        code_snippet: str,
        query: str,
        cwe_ids: Optional[List[str]] = None,
        constraints: Optional[List[str]] = None,
        optimize: bool = True
    ) -> str:
        """Build prompt for code security analysis"""
        context = self.context_manager.create_context(
            query=query,
            code_snippet=code_snippet,
            cwe_ids=cwe_ids,
            constraints=constraints
        )

        template = self.registry.get("code_analysis")
        if not template:
            return self._fallback_prompt(query)

        context_dict = self.context_manager.format_context_for_template(context)
        prompt = template.render(context_dict)

        if optimize:
            prompt = self.optimizer.optimize(prompt)

        self._record_metrics(prompt, "code_analysis")
        return prompt

    def build_cot_prompt(
        self,
        query: str,
        background_info: str = "",
        optimize: bool = True
    ) -> str:
        """Build Chain-of-Thought prompt"""
        context = self.context_manager.create_context(
            query=query,
            background_info=background_info
        )

        template = self.registry.get("cot_reasoning")
        if not template:
            return self._fallback_prompt(query)

        context_dict = self.context_manager.format_context_for_template(context)
        prompt = template.render(context_dict)

        if optimize:
            prompt = self.optimizer.optimize(prompt)

        self._record_metrics(prompt, "cot_reasoning")
        return prompt

    def build_verification_prompt(
        self,
        original_query: str,
        initial_response: str,
        optimize: bool = True
    ) -> str:
        """Build verification prompt"""
        context = self.context_manager.create_context(
            query=original_query,
            background_info=initial_response
        )

        template = self.registry.get("verification")
        if not template:
            return self._fallback_prompt(original_query)

        context_dict = self.context_manager.format_context_for_template(context)
        prompt = template.render(context_dict)

        if optimize:
            prompt = self.optimizer.optimize(prompt)

        self._record_metrics(prompt, "verification")
        return prompt

    def build_payload_generation_prompt(
        self,
        vuln_type: str,
        query: str,
        target_system: str = "",
        cwe_ids: Optional[List[str]] = None,
        related_payloads: Optional[List[str]] = None,
        optimize: bool = True
    ) -> str:
        """Build payload generation prompt"""
        context = self.context_manager.create_context(
            query=query,
            cwe_ids=cwe_ids,
            target_system=target_system,
            related_payloads=related_payloads or []
        )
        context.metadata["vuln_type"] = vuln_type

        template = self.registry.get("payload_generation")
        if not template:
            return self._fallback_prompt(query)

        context_dict = self.context_manager.format_context_for_template(context)
        context_dict["vuln_type"] = vuln_type
        prompt = template.render(context_dict)

        if optimize:
            prompt = self.optimizer.optimize(prompt)

        self._record_metrics(prompt, "payload_generation")
        return prompt

    def build_embedding_prompt(self, text: str) -> str:
        """Build prompt for semantic embedding"""
        return f"Analyze and create semantic representation for: {text}"

    def build_exploit_design_prompt(
        self,
        query: str,
        cwe_ids: Optional[List[str]] = None,
        cve_ids: Optional[List[str]] = None,
        target_system: str = "",
        constraints: Optional[List[str]] = None,
        optimize: bool = True
    ) -> str:
        """Build exploit design prompt"""
        context = self.context_manager.create_context(
            query=query,
            cwe_ids=cwe_ids,
            cve_ids=cve_ids,
            target_system=target_system,
            constraints=constraints
        )

        template = self.registry.get("exploit_design")
        if not template:
            return self._fallback_prompt(query)

        context_dict = self.context_manager.format_context_for_template(context)
        prompt = template.render(context_dict)

        if optimize:
            prompt = self.optimizer.optimize(prompt)

        self._record_metrics(prompt, "exploit_design")
        return prompt

    def _fallback_prompt(self, query: str) -> str:
        """Fallback prompt when template is not available"""
        return f"Security Analysis Request: {query}\n\nPlease provide a detailed security analysis."

    def _record_metrics(self, prompt: str, template_name: str) -> None:
        """Record metrics for the generated prompt"""
        self.last_metrics = PromptMetrics(
            token_estimate=self.optimizer.estimate_tokens(prompt),
            complexity_score=self.optimizer.calculate_complexity(prompt),
            template_used=template_name
        )
        self.logger.debug(
            f"Prompt metrics - Tokens: {self.last_metrics.token_estimate}, "
            f"Complexity: {self.last_metrics.complexity_score:.2f}"
        )

    def get_last_metrics(self) -> Optional[PromptMetrics]:
        """Get metrics from last generated prompt"""
        return self.last_metrics

    def list_available_templates(self) -> List[str]:
        """List all available prompt templates"""
        return self.registry.list_all()

    def register_custom_template(self, template: PromptTemplate) -> None:
        """Register a custom prompt template"""
        self.registry.register(template)
        self.logger.info(f"Registered custom template: {template.name}")


# ============================================================================
# TESTING SECTION
# ============================================================================

def run_tests():
    """Comprehensive test suite for prompt builder"""

    print("\n" + "="*80)
    print("PROMPT BUILDER COMPREHENSIVE TEST SUITE")
    print("="*80 + "\n")

    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    # Test 1: Template Registry
    print("[TEST 1] Template Registry")
    print("-" * 80)
    registry = PromptTemplateRegistry()
    templates = registry.list_all()
    print(f"✓ Loaded {len(templates)} default templates")
    print(f"  Templates: {', '.join(templates)}")
    assert len(templates) > 0, "No templates loaded"
    print()

    # Test 2: Context Manager
    print("[TEST 2] Context Manager")
    print("-" * 80)
    ctx_manager = ContextManager()
    context = ctx_manager.create_context(
        query="Analyze buffer overflow vulnerability",
        cwe_ids=["CWE-131"],
        cve_ids=["CVE-2023-12345"],
        background_info="This is a test vulnerability",
        target_system="Linux x64"
    )
    assert context.query == "Analyze buffer overflow vulnerability"
    print(f"✓ Context created with {len(context.cwe_ids)} CWE IDs")
    context_dict = ctx_manager.format_context_for_template(context)
    assert "query" in context_dict
    print(f"✓ Context formatted successfully")
    print()

    # Test 3: Prompt Optimizer
    print("[TEST 3] Prompt Optimizer")
    print("-" * 80)
    optimizer = PromptOptimizer()
    test_prompt = "Please analyze this code please if possible thank you"
    optimized = optimizer.optimize(test_prompt)
    assert len(optimized) <= len(test_prompt)
    print(f"✓ Optimized prompt (reduced redundancy)")
    print(f"  Original length: {len(test_prompt)}")
    print(f"  Optimized length: {len(optimized)}")

    token_estimate = optimizer.estimate_tokens("This is a test prompt for token estimation")
    print(f"✓ Token estimate: {token_estimate} tokens")

    complexity = optimizer.calculate_complexity("Analyze vulnerabilities in code")
    print(f"✓ Complexity score: {complexity:.2f}")
    print()

    # Test 4: Vulnerability Analysis Prompt
    print("[TEST 4] Vulnerability Analysis Prompt")
    print("-" * 80)
    builder = PromptBuilder()
    vuln_prompt = builder.build_vulnerability_analysis_prompt(
        query="What are the security implications of buffer overflow?",
        cwe_ids=["CWE-131"],
        cve_ids=["CVE-2023-12345"],
        background_info="A buffer overflow in the string parsing function",
        target_system="Linux Server"
    )
    assert "vulnerability" in vuln_prompt.lower()
    print(f"✓ Generated vulnerability analysis prompt")
    print(f"  Length: {len(vuln_prompt)} characters")
    metrics = builder.get_last_metrics()
    print(f"  Estimated tokens: {metrics.token_estimate}")
    print()

    # Test 5: Code Analysis Prompt
    print("[TEST 5] Code Analysis Prompt")
    print("-" * 80)
    code_snippet = """
    void process_input(char *input) {
        char buffer[128];
        strcpy(buffer, input);  // Dangerous!
    }
    """
    code_prompt = builder.build_code_analysis_prompt(
        code_snippet=code_snippet,
        query="Find security vulnerabilities in this code",
        cwe_ids=["CWE-78", "CWE-79"]
    )
    assert "code" in code_prompt.lower() or "security" in code_prompt.lower()
    print(f"✓ Generated code analysis prompt")
    print(f"  Includes code snippet: {code_snippet[:50]}...")
    print()

    # Test 6: Chain-of-Thought Prompt
    print("[TEST 6] Chain-of-Thought Prompt")
    print("-" * 80)
    cot_prompt = builder.build_cot_prompt(
        query="How does SQL injection work?",
        background_info="Query string concatenation issue"
    )
    assert "step" in cot_prompt.lower() or "think" in cot_prompt.lower()
    print(f"✓ Generated CoT prompt")
    print(f"  Includes structured reasoning steps")
    print()

    # Test 7: Verification Prompt
    print("[TEST 7] Verification Prompt")
    print("-" * 80)
    verify_prompt = builder.build_verification_prompt(
        original_query="Is XSS a critical vulnerability?",
        initial_response="Yes, XSS allows attackers to inject scripts"
    )
    assert "verify" in verify_prompt.lower() or "verify" in verify_prompt.lower()
    print(f"✓ Generated verification prompt")
    print()

    # Test 8: Payload Generation Prompt
    print("[TEST 8] Payload Generation Prompt")
    print("-" * 80)
    payload_prompt = builder.build_payload_generation_prompt(
        vuln_type="Command Injection",
        query="Generate a test payload for command injection",
        target_system="Apache Web Server",
        cwe_ids=["CWE-78"]
    )
    assert "payload" in payload_prompt.lower()
    print(f"✓ Generated payload generation prompt")
    print()

    # Test 9: Custom Template Registration
    print("[TEST 9] Custom Template Registration")
    print("-" * 80)
    custom_template = PromptTemplate(
        name="custom_analysis",
        type=PromptType.VULNERABILITY_ANALYSIS,
        template="Custom template for {query}",
        required_fields=["query"],
        description="Test custom template"
    )
    builder.register_custom_template(custom_template)
    templates = builder.list_available_templates()
    assert "custom_analysis" in templates
    print(f"✓ Custom template registered successfully")
    print(f"  Total templates now: {len(templates)}")
    print()

    # Test 10: Prompt Metrics
    print("[TEST 10] Prompt Metrics")
    print("-" * 80)
    builder.build_vulnerability_analysis_prompt(
        query="Test metrics",
        optimize=True
    )
    metrics = builder.get_last_metrics()
    assert metrics is not None
    print(f"✓ Metrics recorded:")
    print(f"  Token estimate: {metrics.token_estimate}")
    print(f"  Complexity: {metrics.complexity_score:.3f}")
    print(f"  Template: {metrics.template_used}")
    print()

    # Test 11: Template by Security Level
    print("[TEST 11] Template Filtering by Security Level")
    print("-" * 80)
    critical_templates = registry.list_by_security_level(SecurityLevel.CRITICAL)
    high_templates = registry.list_by_security_level(SecurityLevel.HIGH)
    print(f"✓ Critical security templates: {len(critical_templates)}")
    print(f"✓ High security templates: {len(high_templates)}")
    print()

    # Test 12: Exploit Design Prompt
    print("[TEST 12] Exploit Design Prompt")
    print("-" * 80)
    exploit_prompt = builder.build_exploit_design_prompt(
        query="Design an exploit for the vulnerability",
        cwe_ids=["CWE-416"],
        cve_ids=["CVE-2023-99999"],
        target_system="Windows 10 x64",
        constraints=["Must not trigger AV", "Must clean up traces"]
    )
    assert "exploit" in exploit_prompt.lower() or "poc" in exploit_prompt.lower()
    print(f"✓ Generated exploit design prompt")
    print()

    print("="*80)
    print("ALL TESTS PASSED ✓")
    print("="*80 + "\n")

    return True


# ============================================================================
# Main Entry Point
# ============================================================================

if __name__ == "__main__":
    success = run_tests()
    if success:
        print("Prompt Builder is ready for integration!")