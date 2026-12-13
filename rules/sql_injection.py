"""SQL injection: queries built by gluing strings together instead of using parameters."""
from __future__ import annotations

from core.models import CodeInput, Finding

from .base import ANY, GO, JAVA, JS, PHP, PY, RUBY, RUST, Rule, run_rules

NAME = "sql_injection"
DESCRIPTION = "SQL statements assembled with concatenation, formatting or f-strings"

_FIX = ("Use parameterised queries (placeholders such as ? or %s) and pass values separately "
        "instead of building the SQL text.")

RULES = [
    Rule(
        id="SQL001", title="Query built inside execute()", severity="high", cwe="CWE-89", languages=PY,
        pattern=(r"""\.(?:execute|executemany|executescript|raw)\s*\(\s*(?:[rb]?f(?:"[^"]*\{|'[^']*\{)"""
                 r"""|[rbu]?(?:"[^"]*"|'[^']*')\s*(?:%|\+|\.format\s*\())"""),
        message="The SQL passed to execute() is built with formatting or concatenation, so input can change the query.",
        recommendation=_FIX,
    ),
    Rule(
        id="SQL002", title="SQL string built dynamically", severity="medium", cwe="CWE-89", languages=ANY,
        pattern=(r"""(?i)^(?=.*\b(?:select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from)\b)"""
                 r"""(?=.*(?:["']\s*\+|\+\s*["']|["']\s*%\s*(?:\(|[A-Za-z_]\w*\s*(?:[,)\]]|$))"""
                 r"""|\.format\s*\(|\$\{|\bf["']|\bformat!\s*\(\s*r?#*"[^\n]*\{))"""),
        message="A SQL statement is assembled from pieces at runtime. If any piece is user input it is injectable.",
        recommendation=_FIX,
    ),
    Rule(
        id="SQL003", title="PHP query uses request data", severity="high", cwe="CWE-89", languages=PHP,
        pattern=(r"""(?i)(?:\b(?:mysql_query|mysqli_query|pg_query)|->query)\s*\(.*"""
                 r"""(?:\$_(?:GET|POST|REQUEST|COOKIE)|["']\s*\.\s*\$)"""),
        message="A PHP database call includes request data or concatenated variables in the SQL.",
        recommendation="Use PDO or mysqli prepared statements with bound parameters.",
    ),
    Rule(
        id="SQL004", title="JavaScript query built with template or concatenation", severity="high",
        cwe="CWE-89", languages=JS,
        pattern=r"""\.(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)""",
        message="A database call receives a string built from variables.",
        recommendation="Use placeholders ($1 or ?) and pass the values as the second argument.",
    ),
    Rule(
        id="SQL005", title="Java SQL statement built by concatenation", severity="high",
        cwe="CWE-89", languages=JAVA,
        pattern=r"""\.(?:executeQuery|executeUpdate|execute|prepareStatement)\s*\(\s*["'][^"']*["']\s*\+""",
        message="A JDBC query is assembled by concatenating strings, enabling SQL injection.",
        recommendation="Use PreparedStatement with ? placeholders and setString()/setInt() bindings.",
    ),
    Rule(
        id="SQL006", title="Go SQL query built dynamically", severity="high",
        cwe="CWE-89", languages=GO,
        pattern=r"""\.(?:Query|QueryRow|Exec)(?:Context)?\s*\(\s*(?:fmt\.Sprintf\s*\(|["'][^"']*["']\s*\+)""",
        message="A Go database/sql call receives a dynamically formatted or concatenated SQL string.",
        recommendation="Use query placeholders ($1 or ?) and pass arguments separately to Query/Exec.",
    ),
    Rule(
        id="SQL007", title="ORM raw SQL with dynamic interpolation", severity="high",
        cwe="CWE-89", languages=PY + RUBY,
        pattern=(r"""\b(?:text|RawSQL)\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:\+|%|\.format\s*\())"""
                 r"""|\.extra\s*\(\s*(?:where|select)\s*=|\.(?:where|find_by_sql|order)\s*\(\s*"[^"]*#\{"""),
        message="Raw ORM SQL helper receives interpolated or concatenated text instead of bound parameters.",
        recommendation="Use ORM filter methods or bind named parameters (e.g. text('... :id').bindparams(id=val)).",
    ),
    Rule(
        id="SQL008", title="Rust query built with format! or concatenation", severity="high", cwe="CWE-89", languages=RUST,
        pattern=r"""(?:\b(?:sqlx::)?(?:query|query_as|query_scalar)(?:::<[^()]*>)?|\bsql_query|\.(?:execute|execute_batch|query|query_row|query_map|query_one|query_opt|batch_execute|prepare))\s*\(\s*&?\s*(?:format!\s*\(|\(?\s*String::from\s*\([^)]*\)\s*\+)""",
        message="A database call receives SQL built at runtime, so input can change the query.",
        recommendation="Use placeholders and bind values: sqlx .bind(), rusqlite params![], or Diesel .bind().",
    ),
]


def check(code: CodeInput) -> list[Finding]:
    return run_rules(code, RULES)
