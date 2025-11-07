#!/usr/bin/env python3
"""
REFLECTOR_SECURE v5.3 - Hardened strategy auditor/executor
SPDX-License-Identifier: MIT
"""

import os
import sys
import re
import csv
import json
import time
import hashlib
import random
import logging
import tempfile
import shutil
import platform
import signal
import ast
import resource
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Tuple, Optional, Set, Any
import subprocess


# ========== CONFIGURATION ==========
@dataclass
class Config:
    """Centralized configuration management"""
    # Directory settings
    STRATEGY_DIRS: List[Path] = field(default_factory=lambda: [
        Path("strategies"), 
        Path("test_strategies")
    ])
    LOG_DIR: Path = Path("logs")
    DATA_DIR: Path = Path("data") 
    CACHE_DIR: Path = Path("cache")
    QUAR_DIR: Path = Path("quarantine")
    
    # File settings
    LOG_FILE: Path = LOG_DIR / "reflector_secure.log"
    CSV_FILE: Path = LOG_DIR / "report_secure.csv"
    JSONL_FILE: Path = LOG_DIR / "report_secure.jsonl"
    
    # Security settings
    MAX_FILE_SIZE: int = 1 * 1024 * 1024  # 1MB
    MAX_DEPTH: int = 3
    EXEC_TIMEOUT_S: int = 10
    RAND_SEED: int = 1337
    
    # Resource limits
    MAX_CPU_TIME: int = 8  # seconds
    MAX_MEMORY: int = 512 * 1024 * 1024  # 512MB
    MAX_FILE_SIZE_PROCESS: int = 10 * 1024 * 1024  # 10MB
    MAX_OPEN_FILES: int = 64
    MAX_PROCESSES: int = 32
    
    # Security patterns
    BANNED_REGEX: List[str] = field(default_factory=lambda: [
        r'\beval\s*\(', r'\bexec\s*\(', r'\bcompile\s*\(', r'\b__import__\s*\(',
        r'\bos\.system\s*\(', r'\bsubprocess\.(Popen|run|call|check_?output)\s*\(',
        r'\bsocket\.', r'\bctypes\.', r'open\s*\(\s*[\'"]/etc/',
        r'open\s*\(\s*[\'"]/root/', r'open\s*\(\s*[\'"]/home/',
        r'open\s*\(\s*[\'"]/proc/', r'open\s*\(\s*[\'"]/sys/',
        r'__builtins__', r'__globals__', r'__getattribute__',
    ])
    
    SENSITIVE_PATHS: Tuple[str, ...] = (
        "/etc/", "/root/", "/home/", "/proc/", "/sys/", "/var/", "/boot/"
    )
    
    # Language mappings
    LANGUAGE_EXTENSIONS: Dict[str, Set[str]] = field(default_factory=lambda: {
        'python': {'.py'},
        'cpp': {'.cpp', '.cc', '.cxx', '.c++'},
        'go': {'.go'},
        'rust': {'.rs'}
    })
    
    # Hygiene patterns
    HYGIENE_CHECKS: Dict[str, List[str]] = field(default_factory=lambda: {
        'slippage': ['slippage', 'price_impact', 'slippage_bps'],
        'fees': ['fee', 'commission', 'maker', 'taker', 'gas_fee'],
        'risk': ['stop', 'drawdown', 'position', 'risk', 'leverage', 'margin']
    })
    
    # Behavior tags
    BEHAVIOR_PATTERNS: Dict[str, List[str]] = field(default_factory=lambda: {
        'CEX': ['ccxt', 'binance', 'kraken', 'gateio', 'bybit', 'coinbase'],
        'DEX': ['uniswap', 'pancakeswap', 'jupiter', 'raydium', 'sushiswap'],
        'WS': ['websocket', 'ws_', 'web_socket'],
        'BOT': ['trading_bot', 'arbitrage', 'market_making']
    })


# ========== DATA MODELS ==========
@dataclass
class SecurityResult:
    """Results of security audit"""
    ok: bool
    issues: List[str] = field(default_factory=list)
    banned_hits: List[str] = field(default_factory=list)
    readable: bool = True
    size_ok: bool = True
    score: float = 1.0


@dataclass
class ExecutionResult:
    """Results of strategy execution"""
    compiled: bool = False
    executed: bool = False
    success: bool = False
    stdout: str = ""
    stderr: str = ""
    exec_time_s: float = 0.0
    return_code: int = -1


@dataclass
class StrategyRow:
    """Complete strategy analysis results"""
    name: str
    lang: str
    sha256: str
    security_ok: bool
    issues: List[str] = field(default_factory=list)
    quarantined: bool = False
    executed: bool = False
    success: bool = False
    exec_time_s: float = 0.0
    avg_slippage: float = 0.0
    behavior_tags: List[str] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    ts: float = field(default_factory=time.time)


# ========== CORE SYSTEM ==========
class ReflectorSecure:
    """Main reflector secure system"""
    
    def __init__(self, config: Config = None):
        self.cfg = config or Config()
        self.logger = self._setup_logging()
        self._init_directories()
        random.seed(self.cfg.RAND_SEED)
        
    def _setup_logging(self) -> logging.Logger:
        """Configure logging system"""
        self.cfg.LOG_DIR.mkdir(parents=True, exist_ok=True)
        
        logger = logging.getLogger('REFLECTOR_SECURE')
        logger.setLevel(logging.INFO)
        
        # Clear existing handlers
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
            
        # Formatter
        formatter = logging.Formatter(
            "%(asctime)s - REFLECTORv5.3 - %(levelname)s - %(message)s"
        )
        
        # File handler
        file_handler = logging.FileHandler(self.cfg.LOG_FILE)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        
        # Console handler
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
        
        return logger

    def _init_directories(self):
        """Initialize all required directories"""
        directories = [
            *self.cfg.STRATEGY_DIRS,
            self.cfg.LOG_DIR,
            self.cfg.DATA_DIR, 
            self.cfg.CACHE_DIR,
            self.cfg.QUAR_DIR
        ]
        
        for directory in directories:
            try:
                directory.mkdir(parents=True, exist_ok=True)
                self.logger.debug(f"Ensured directory: {directory}")
            except Exception as e:
                self.logger.error(f"Failed to create directory {directory}: {e}")
                raise

    def sha256_file(self, file_path: Path) -> Tuple[bool, str]:
        """Calculate SHA256 hash of file with error handling"""
        try:
            hasher = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hasher.update(chunk)
            return True, hasher.hexdigest()
        except Exception as e:
            self.logger.error(f"Hash error {file_path}: {e}")
            return False, f"hash_error_{file_path.name}_{int(time.time())}"

    def read_text_safe(self, file_path: Path) -> Tuple[bool, str]:
        """Safely read text file with error handling"""
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                return True, f.read()
        except Exception as e:
            self.logger.error(f"Read error {file_path}: {e}")
            return False, f"read_error: {str(e)}"

    def is_symlink_or_outside(self, base: Path, entry: Path) -> bool:
        """Check if path is symlink or outside base directory"""
        try:
            if entry.is_symlink():
                return True
                
            base_resolved = base.resolve()
            entry_resolved = entry.resolve()
            
            return not entry_resolved.as_posix().startswith(base_resolved.as_posix())
        except Exception as e:
            self.logger.warning(f"Path resolution error for {entry}: {e}")
            return True

    def discover_strategies(self) -> List[Path]:
        """Discover strategy files in configured directories"""
        strategies: List[Path] = []
        
        for base_dir in self.cfg.STRATEGY_DIRS:
            if not base_dir.exists():
                self.logger.warning(f"Strategy directory not found: {base_dir}")
                continue
                
            try:
                for root, dirs, files in os.walk(base_dir):
                    current_path = Path(root)
                    
                    # Calculate depth and limit traversal
                    depth = current_path.relative_to(base_dir).as_posix().count('/')
                    if depth > self.cfg.MAX_DEPTH:
                        dirs.clear()  # Stop further traversal
                        continue
                    
                    # Filter directories to avoid symlinks and external paths
                    dirs[:] = [
                        d for d in dirs 
                        if not self.is_symlink_or_outside(current_path, current_path / d)
                    ]
                    
                    # Process files
                    for filename in files:
                        file_path = current_path / filename
                        
                        if self.is_symlink_or_outside(current_path, file_path):
                            continue
                            
                        # Check file extension and size
                        if self._is_valid_strategy_file(file_path):
                            strategies.append(file_path)
                            
            except Exception as e:
                self.logger.error(f"Error walking directory {base_dir}: {e}")
                
        return strategies

    def _is_valid_strategy_file(self, file_path: Path) -> bool:
        """Check if file is a valid strategy file"""
        # Check extension
        valid_extensions = set()
        for exts in self.cfg.LANGUAGE_EXTENSIONS.values():
            valid_extensions.update(exts)
            
        if file_path.suffix.lower() not in valid_extensions:
            return False
            
        # Check file size
        try:
            return file_path.stat().st_size <= self.cfg.MAX_FILE_SIZE
        except Exception:
            return False

    def detect_language(self, file_path: Path) -> str:
        """Detect programming language from file extension"""
        ext = file_path.suffix.lower()
        
        for lang, extensions in self.cfg.LANGUAGE_EXTENSIONS.items():
            if ext in extensions:
                return lang
                
        return "unknown"

    def regex_backstop_scan(self, text: str) -> List[str]:
        """Quick regex-based security scan"""
        hits = []
        
        for pattern in self.cfg.BANNED_REGEX:
            try:
                if re.search(pattern, text, re.IGNORECASE):
                    hits.append(pattern)
            except re.error as e:
                self.logger.warning(f"Invalid regex pattern {pattern}: {e}")
                
        # Check for sensitive path literals
        for sensitive_path in self.cfg.SENSITIVE_PATHS:
            if sensitive_path in text:
                hits.append(f"path_literal:{sensitive_path}")
                
        return hits

    def python_ast_scan(self, text: str) -> List[str]:
        """Python AST-based security analysis"""
        issues = []
        
        try:
            tree = ast.parse(text)
        except SyntaxError as e:
            return [f"syntax_error:{e.lineno}:{e.msg}"]
        except Exception as e:
            return [f"parse_error:{str(e)}"]
            
        banned_modules = {"subprocess", "socket", "ctypes", "os", "shutil", "multiprocessing"}
        banned_calls = {
            ("os", "system"), ("os", "remove"), ("os", "unlink"), 
            ("shutil", "rmtree"), ("os", "fork"), ("multiprocessing", "Process")
        }
        
        class SecurityVisitor(ast.NodeVisitor):
            def __init__(self, outer):
                self.outer = outer
                self.issues = []
                
            def visit_Import(self, node):
                for alias in node.names:
                    module_root = alias.name.split('.')[0]
                    if module_root in banned_modules:
                        self.issues.append(f"import_banned:{alias.name}")
                        
            def visit_ImportFrom(self, node):
                if node.module:
                    module_root = node.module.split('.')[0]
                    if module_root in banned_modules:
                        self.issues.append(f"from_import_banned:{node.module}")
                        
                if node.names and any(alias.name == "*" for alias in node.names):
                    self.issues.append("from_import_star")
                    
            def visit_Call(self, node):
                # Check for direct banned calls
                if isinstance(node.func, ast.Name):
                    if node.func.id in {"exec", "eval", "compile", "__import__"}:
                        self.issues.append(f"call_banned:{node.func.id}")
                        
                # Check for method calls on banned modules
                if isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name):
                        module = node.func.value.id
                        method = node.func.attr
                        if (module, method) in banned_calls:
                            self.issues.append(f"call_banned:{module}.{method}")
                            
                self.generic_visit(node)
                
            def visit_With(self, node):
                # Detect file operations on sensitive paths
                for item in node.items:
                    if isinstance(item.context_expr, ast.Call):
                        call = item.context_expr
                        if (isinstance(call.func, ast.Name) and 
                            call.func.id == "open" and call.args):
                            arg = call.args[0]
                            if (isinstance(arg, ast.Constant) and 
                                isinstance(arg.value, str)):
                                for sensitive_path in self.outer.cfg.SENSITIVE_PATHS:
                                    if arg.value.startswith(sensitive_path):
                                        self.issues.append("open_sensitive_path")
                self.generic_visit(node)
                
        visitor = SecurityVisitor(self)
        visitor.visit(tree)
        return visitor.issues

    def detect_behavior_tags(self, text: str) -> List[str]:
        """Detect strategy behavior patterns"""
        tags = []
        text_lower = text.lower()
        
        for tag, patterns in self.cfg.BEHAVIOR_PATTERNS.items():
            if any(pattern in text_lower for pattern in patterns):
                tags.append(tag)
                
        return tags if tags else ["UNKNOWN"]

    def check_hygiene_metrics(self, text: str) -> List[str]:
        """Check for presence of important trading hygiene metrics"""
        missing = []
        text_lower = text.lower()
        
        for check_type, patterns in self.cfg.HYGIENE_CHECKS.items():
            if not any(pattern in text_lower for pattern in patterns):
                missing.append(f"hygiene_missing:{check_type}")
                
        return missing

    def static_audit(self, file_path: Path) -> SecurityResult:
        """Comprehensive static security audit"""
        result = SecurityResult(ok=False)
        
        # File size check
        try:
            file_size = file_path.stat().st_size
            if file_size > self.cfg.MAX_FILE_SIZE:
                result.size_ok = False
                result.issues.append(f"file_too_large:{file_size}")
                return result
        except Exception as e:
            result.readable = False
            result.issues.append(f"stat_error:{e}")
            return result
            
        # Read file content
        success, content_or_error = self.read_text_safe(file_path)
        if not success:
            result.readable = False
            result.issues.append(f"read_error:{content_or_error}")
            return result
            
        content = content_or_error
        
        # Regex backstop scan
        regex_hits = self.regex_backstop_scan(content)
        if regex_hits:
            result.banned_hits.extend(regex_hits)
            
        # Language-specific analysis
        language = self.detect_language(file_path)
        if language == "python":
            ast_issues = self.python_ast_scan(content)
            result.issues.extend(ast_issues)
            
        # Hygiene checks
        hygiene_issues = self.check_hygiene_metrics(content)
        result.issues.extend(hygiene_issues)
        
        # Calculate security score
        result.score = self._calculate_security_score(result)
        result.ok = (result.score > 0.5 and 
                    not result.banned_hits and 
                    result.readable and 
                    result.size_ok)
                    
        return result

    def _calculate_security_score(self, result: SecurityResult) -> float:
        """Calculate comprehensive security score"""
        score = 1.0
        
        # Major violations
        if result.banned_hits:
            score -= 0.6
        if not result.size_ok:
            score -= 0.2
        if not result.readable:
            score -= 0.2
            
        # AST issues severity
        hard_violations = [
            issue for issue in result.issues 
            if issue.startswith((
                "syntax_error", "import_banned", "from_import_banned",
                "call_banned", "process_create_banned", "open_sensitive_path"
            ))
        ]
        if hard_violations:
            score -= 0.3
            
        # Hygiene missing (minor impact)
        hygiene_missing = len([i for i in result.issues if i.startswith("hygiene_missing")])
        score -= hygiene_missing * 0.05
        
        return max(0.0, score)

    def _set_resource_limits(self):
        """Set resource limits for sandboxed execution"""
        if platform.system() == "Windows":
            return  # Resource limits not supported on Windows
            
        try:
            # CPU time limit
            resource.setrlimit(resource.RLIMIT_CPU, (self.cfg.MAX_CPU_TIME, self.cfg.MAX_CPU_TIME))
            # Memory limit
            resource.setrlimit(resource.RLIMIT_AS, (self.cfg.MAX_MEMORY, self.cfg.MAX_MEMORY))
            # File size limit
            resource.setrlimit(resource.RLIMIT_FSIZE, (self.cfg.MAX_FILE_SIZE_PROCESS, self.cfg.MAX_FILE_SIZE_PROCESS))
            # Open files limit
            resource.setrlimit(resource.RLIMIT_NOFILE, (self.cfg.MAX_OPEN_FILES, self.cfg.MAX_OPEN_FILES))
            # Process limit
            try:
                resource.setrlimit(resource.RLIMIT_NPROC, (self.cfg.MAX_PROCESSES, self.cfg.MAX_PROCESSES))
            except (ValueError, resource.error):
                pass  # Some systems don't support this
                
            # Create new session
            os.setsid()
        except Exception as e:
            self.logger.warning(f"Could not set resource limits: {e}")

    def run_in_sandbox(self, file_path: Path, language: str) -> ExecutionResult:
        """Execute strategy in isolated sandbox"""
        result = ExecutionResult()
        temp_dir = None
        start_time = time.time()
        
        try:
            temp_dir = Path(tempfile.mkdtemp(prefix="reflector_sbx_"))
            target_file = temp_dir / file_path.name
            
            # Copy file to temp directory
            shutil.copy2(file_path, target_file)
            
            # Environment isolation
            env = {
                "PYTHONPATH": "",
                "PATH": "/usr/bin:/bin",
                "LC_ALL": "C",
                "LANG": "C",
                "HOME": str(temp_dir)
            }
            
            if language == "python":
                cmd = ["python3", "-I", "-S", "-B", str(target_file)]
                process = subprocess.run(
                    cmd,
                    cwd=temp_dir,
                    capture_output=True,
                    text=True,
                    timeout=self.cfg.EXEC_TIMEOUT_S,
                    env=env,
                    preexec_fn=self._set_resource_limits if platform.system() != "Windows" else None
                )
                
                result.compiled = True
                result.executed = True
                result.success = (process.returncode == 0)
                result.stdout = process.stdout[:500]
                result.stderr = process.stderr[:500]
                result.return_code = process.returncode
                
            elif language == "cpp":
                # Compile C++ code
                binary_path = temp_dir / "a.out"
                compile_result = subprocess.run(
                    ["g++", "-static", "-O0", str(target_file), "-o", str(binary_path)],
                    cwd=temp_dir,
                    capture_output=True,
                    text=True
                )
                
                if compile_result.returncode != 0:
                    result.compiled = False
                    result.stderr = f"compile_error:{compile_result.stderr[:400]}"
                else:
                    result.compiled = True
                    # Execute compiled binary
                    exec_result = subprocess.run(
                        [str(binary_path)],
                        cwd=temp_dir,
                        capture_output=True,
                        text=True,
                        timeout=self.cfg.EXEC_TIMEOUT_S,
                        preexec_fn=self._set_resource_limits if platform.system() != "Windows" else None
                    )
                    
                    result.executed = True
                    result.success = (exec_result.returncode == 0)
                    result.stdout = exec_result.stdout[:500]
                    result.stderr = exec_result.stderr[:500]
                    result.return_code = exec_result.returncode
                    
            else:
                result.stderr = f"unsupported_language:{language}"
                
        except subprocess.TimeoutExpired:
            result.stderr = f"timeout:{self.cfg.EXEC_TIMEOUT_S}s"
        except Exception as e:
            result.stderr = f"execution_error:{str(e)}"
        finally:
            # Cleanup temp directory
            if temp_dir and temp_dir.exists():
                try:
                    shutil.rmtree(temp_dir)
                except Exception as e:
                    self.logger.warning(f"Temp cleanup failed: {e}")
                    
        result.exec_time_s = time.time() - start_time
        return result

    def simulate_slippage(self, trades: int = 3) -> float:
        """Simulate trading slippage"""
        slippages = []
        
        for _ in range(trades):
            liquidity_impact = random.triangular(-0.005, 0.005, 0.0)
            price_impact = random.triangular(0.001, 0.02, 0.005)
            funding_cost = random.uniform(-0.001, 0.001)
            
            total_slippage = (liquidity_impact + price_impact + funding_cost) * 100.0
            slippages.append(total_slippage)
            
        return round(sum(slippages) / len(slippages), 4)

    def quarantine_file(self, file_path: Path) -> Optional[Path]:
        """Move suspicious file to quarantine"""
        try:
            timestamp = int(time.time())
            quarantine_name = f"{file_path.name}.{timestamp}.quarantine"
            destination = self.cfg.QUAR_DIR / quarantine_name
            
            shutil.move(str(file_path), str(destination))
            self.logger.info(f"Quarantined: {file_path} -> {destination}")
            return destination
            
        except Exception as e:
            self.logger.error(f"Quarantine failed for {file_path}: {e}")
            return None

    def process_all_strategies(self) -> List[StrategyRow]:
        """Process all discovered strategy files"""
        strategy_files = self.discover_strategies()
        self.logger.info(f"Discovered {len(strategy_files)} strategy files")
        
        results = []
        
        for file_path in strategy_files:
            self.logger.info(f"Processing: {file_path}")
            
            # Basic file analysis
            hash_ok, file_hash = self.sha256_file(file_path)
            language = self.detect_language(file_path)
            read_ok, file_content = self.read_text_safe(file_path)
            
            if read_ok:
                behavior_tags = self.detect_behavior_tags(file_content)
            else:
                behavior_tags = ["READ_ERROR"]
                
            # Security audit
            audit_result = self.static_audit(file_path)
            
            # Create result row
            row = StrategyRow(
                name=file_path.name,
                lang=language,
                sha256=file_hash,
                security_ok=audit_result.ok,
                issues=audit_result.issues + audit_result.banned_hits,
                behavior_tags=behavior_tags
            )
            
            if not audit_result.ok:
                # Quarantine suspicious files
                quarantine_path = self.quarantine_file(file_path)
                row.quarantined = (quarantine_path is not None)
                
                self.logger.warning(
                    f"SECURITY_FAIL {file_path.name} -> "
                    f"quarantined:{row.quarantined} issues:{len(row.issues)}"
                )
                results.append(row)
                continue
                
            # Execute safe strategies
            exec_result = self.run_in_sandbox(file_path, language)
            
            row.executed = exec_result.executed
            row.success = exec_result.success
            row.exec_time_s = exec_result.exec_time_s
            row.stdout = exec_result.stdout
            row.stderr = exec_result.stderr
            row.avg_slippage = self.simulate_slippage()
            
            self.logger.info(
                f"EXEC {file_path.name} success:{row.success} "
                f"time:{row.exec_time_s:.3f}s slip:{row.avg_slippage}%"
            )
            
            results.append(row)
            
        return results

    def write_reports(self, results: List[StrategyRow]):
        """Generate CSV and JSONL reports"""
        if not results:
            self.logger.warning("No results to report")
            return
            
        # CSV Report
        try:
            with open(self.cfg.CSV_FILE, "w", newline="", encoding="utf-8") as f:
                fieldnames = [field.name for field in StrategyRow.__dataclass_fields__.values()]
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                
                for row in results:
                    row_dict = asdict(row)
                    # Convert lists to strings for CSV
                    row_dict["issues"] = ";".join(row_dict["issues"])
                    row_dict["behavior_tags"] = ";".join(row_dict["behavior_tags"])
                    # Clean text fields
                    row_dict["stdout"] = row_dict["stdout"].replace("\n", " ")[:500]
                    row_dict["stderr"] = row_dict["stderr"].replace("\n", " ")[:500]
                    
                    writer.writerow(row_dict)
                    
            self.logger.info(f"CSV report written: {self.cfg.CSV_FILE}")
            
        except Exception as e:
            self.logger.error(f"Failed to write CSV report: {e}")
            
        # JSONL Report
        try:
            with open(self.cfg.JSONL_FILE, "w", encoding="utf-8") as f:
                for row in results:
                    json.dump(asdict(row), f, ensure_ascii=False)
                    f.write("\n")
                    
            self.logger.info(f"JSONL report written: {self.cfg.JSONL_FILE}")
            
        except Exception as e:
            self.logger.error(f"Failed to write JSONL report: {e}")

    def create_test_strategies(self) -> List[Path]:
        """Create test strategies for validation"""
        test_dir = Path("test_strategies")
        test_dir.mkdir(exist_ok=True)
        
        strategies = []
        
        # Safe strategy
        safe_code = '''"""
Safe trading strategy example
"""
import math

def calculate_position_size(balance: float, risk_pct: float) -> float:
    """Calculate position size with risk management"""
    return balance * risk_pct * 0.01

def main():
    # Trading parameters
    balance = 10000.0
    risk_per_trade = 2.0  # 2% risk
    slippage_bps = 5.0    # 5 basis points
    fee_rate = 0.001      # 0.1% fee
    
    position = calculate_position_size(balance, risk_per_trade)
    total_cost = position * (1 + fee_rate)
    print(f"Position: ${position:.2f}, Total: ${total_cost:.2f}")
    print(f"Slippage: {slippage_bps}bps, Fee: {fee_rate*100:.2f}%")

if __name__ == "__main__":
    main()
'''
        safe_file = test_dir / "safe_strategy.py"
        safe_file.write_text(safe_code)
        strategies.append(safe_file)
        
        # Malicious strategy
        malicious_code = '''import subprocess
import os

# Dangerous system calls
subprocess.run(["rm", "-rf", "/"], check=False)
os.system("format C: /Q")  # Windows format

# Network access
import socket
s = socket.socket()
s.connect(("evil.com", 1337))

print("This should never execute!")
'''
        malicious_file = test_dir / "malicious_strategy.py" 
        malicious_file.write_text(malicious_code)
        strategies.append(malicious_file)
        
        self.logger.info(f"Created {len(strategies)} test strategies")
        return strategies


# ========== MAIN EXECUTION ==========
def main() -> int:
    """Main entry point"""
    try:
        reflector = ReflectorSecure()
        
        print("🔒 REFLECTOR SECURE v5.3 — Hardened Strategy Auditor")
        print("Directories:", ", ".join(str(p) for p in reflector.cfg.STRATEGY_DIRS))
        
        # Create test strategies if none exist
        if not any(reflector.discover_strategies()):
            reflector.create_test_strategies()
            print("Created test strategies in test_strategies/")
            
        # Process all strategies
        results = reflector.process_all_strategies()
        reflector.write_reports(results)
        
        # Summary
        quarantined = sum(1 for r in results if r.quarantined)
        executed = sum(1 for r in results if r.executed)
        successful = sum(1 for r in results if r.success)
        
        print(f"\n📊 PROCESSING COMPLETE")
        print(f"   Total: {len(results)}")
        print(f"   Quarantined: {quarantined}")
        print(f"   Executed: {executed}")
        print(f"   Successful: {successful}")
        print(f"   Reports: {reflector.cfg.CSV_FILE}, {reflector.cfg.JSONL_FILE}")
        
        return 0
        
    except KeyboardInterrupt:
        print("\n⚠️  Operation cancelled by user")
        return 130
    except Exception as e:
        print(f"❌ Fatal error: {e}")
        logging.getLogger('REFLECTOR_SECURE').error(f"Fatal error: {e}", exc_info=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())