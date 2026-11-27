# Parameterized SQL, Dynamic Identifiers, and Safe `LIKE` Escaping

## Bound Parameters Everywhere (SQLAlchemy 2.x & `psycopg` 3)

Never interpolate variables into SQL strings with f-strings, `%`, or `.format()`.

```python
from sqlalchemy import text
from sqlalchemy.orm import Session

def find_user_by_email(db: Session, email: str):
    stmt = text("SELECT id, email FROM users WHERE email = :email AND is_active = true")
    return db.execute(stmt, {"email": email}).mappings().one_or_none()
```

## Dynamic Column / Sort / Table Names (`psycopg.sql` + Strict Allowlist)

Bind parameters cannot represent SQL identifiers (table names, column names, `ASC`/`DESC`). Always map user input through a static allowlist dictionary and compose identifiers with `psycopg.sql.Identifier` (or static SQLAlchemy column objects):

```python
from psycopg import Connection, sql

ALLOWED_SORT_COLUMNS: dict[str, str] = {
    "created": "created_at",
    "amount": "total_cents",
    "status": "status",
}
ALLOWED_DIRECTIONS: dict[str, sql.SQL] = {
    "asc": sql.SQL("ASC"),
    "desc": sql.SQL("DESC"),
}

def list_invoices(conn: Connection, sort_key: str, direction: str, limit: int = 50):
    col = ALLOWED_SORT_COLUMNS.get(sort_key)
    dir_sql = ALLOWED_DIRECTIONS.get(direction.lower())
    if col is None or dir_sql is None:
        raise ValueError("Invalid sort parameter")
    query = sql.SQL(
        "SELECT id, total_cents, status FROM invoices ORDER BY {} {} LIMIT %s"
    ).format(sql.Identifier(col), dir_sql)
    with conn.cursor() as cur:
        cur.execute(query, (min(max(limit, 1), 100),))
        return cur.fetchall()
```

## Safe `LIKE` / `ILIKE` Pattern Escaping

Unescaped `%` and `_` in user search queries can cause wildcard DoS or unintended data disclosure. Escape `\`, `%`, and `_` explicitly and declare `ESCAPE '\'`:

```python
from sqlalchemy import select

def escape_like(term: str, escape_char: str = "\\") -> str:
    return (
        term.replace(escape_char, escape_char * 2)
        .replace("%", f"{escape_char}%")
        .replace("_", f"{escape_char}_")
    )

def search_products(db, query_term: str):
    pattern = f"{escape_like(query_term.strip()[:100])}%"
    stmt = select(Product).where(Product.name.ilike(pattern, escape="\\")).limit(50)
    return db.scalars(stmt).all()
```

## ORM Pitfalls

- Avoid Django `QuerySet.extra()`, raw `RawSQL()` with interpolated strings, and SQLAlchemy `text(f"...")`.
- Even inside `ORDER BY` or JSONB path selectors (`->`), validate keys against a strict schema or allowlist.
