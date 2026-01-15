"""TypeDB client wrapper for connection management and query execution."""

from contextlib import contextmanager
from pathlib import Path
from typing import Any, Generator, Optional

from typedb.driver import (
    Credentials,
    Driver,
    DriverOptions,
    Transaction,
    TransactionType,
    TypeDB,
)

from src.config import TypeDBConfig, get_config


class TypeDBClient:
    """Wrapper for TypeDB driver with connection management."""

    def __init__(self, config: Optional[TypeDBConfig] = None):
        """Initialize the TypeDB client.

        Args:
            config: TypeDB configuration. Uses global config if not provided.
        """
        self.config = config or get_config().typedb
        self._driver: Optional[Driver] = None

    @property
    def driver(self) -> Driver:
        """Get or create the TypeDB driver connection."""
        if self._driver is None:
            self._driver = self._create_driver()
        return self._driver

    def _create_driver(self) -> Driver:
        """Create a new TypeDB driver connection.

        Uses TLS if TYPEDB_USE_TLS environment variable is set to 'true'.
        """
        credentials = Credentials(
            self.config.username or "admin",
            self.config.password or "password"
        )
        options = DriverOptions(is_tls_enabled=self.config.use_tls)
        return TypeDB.driver(self.config.address, credentials, options)

    def connect(self) -> "TypeDBClient":
        """Explicitly connect to TypeDB."""
        _ = self.driver
        return self

    def close(self) -> None:
        """Close the TypeDB driver connection."""
        if self._driver is not None:
            self._driver.close()
            self._driver = None

    def __enter__(self) -> "TypeDBClient":
        """Context manager entry."""
        return self.connect()

    def __exit__(self, _exc_type, _exc_val, _exc_tb) -> None:
        """Context manager exit."""
        self.close()

    def database_exists(self, name: Optional[str] = None) -> bool:
        """Check if a database exists.

        Args:
            name: Database name. Uses config default if not provided.
        """
        db_name = name or self.config.database
        return self.driver.databases.contains(db_name)

    def create_database(self, name: Optional[str] = None, drop_existing: bool = False) -> None:
        """Create a database.

        Args:
            name: Database name. Uses config default if not provided.
            drop_existing: If True, drop existing database first.
        """
        db_name = name or self.config.database

        if self.database_exists(db_name):
            if drop_existing:
                self.driver.databases.get(db_name).delete()
            else:
                return

        self.driver.databases.create(db_name)

    def drop_database(self, name: Optional[str] = None) -> None:
        """Drop a database if it exists.

        Args:
            name: Database name. Uses config default if not provided.
        """
        db_name = name or self.config.database
        if self.database_exists(db_name):
            self.driver.databases.get(db_name).delete()

    @contextmanager
    def transaction(
        self,
        transaction_type: TransactionType,
        database: Optional[str] = None,
    ) -> Generator[Transaction, None, None]:
        """Create a transaction context manager.

        Args:
            transaction_type: Type of transaction (READ, WRITE, SCHEMA).
            database: Database name. Uses config default if not provided.

        Yields:
            TypeDB transaction.
        """
        db_name = database or self.config.database
        tx = self.driver.transaction(db_name, transaction_type)
        try:
            yield tx
            if transaction_type in (TransactionType.WRITE, TransactionType.SCHEMA):
                tx.commit()
        except Exception:
            if tx.is_open():
                tx.close()
            raise
        finally:
            if tx.is_open():
                tx.close()

    @contextmanager
    def read_transaction(
        self, database: Optional[str] = None
    ) -> Generator[Transaction, None, None]:
        """Create a read transaction context manager."""
        with self.transaction(TransactionType.READ, database) as tx:
            yield tx

    @contextmanager
    def write_transaction(
        self, database: Optional[str] = None
    ) -> Generator[Transaction, None, None]:
        """Create a write transaction context manager."""
        with self.transaction(TransactionType.WRITE, database) as tx:
            yield tx

    @contextmanager
    def schema_transaction(
        self, database: Optional[str] = None
    ) -> Generator[Transaction, None, None]:
        """Create a schema transaction context manager."""
        with self.transaction(TransactionType.SCHEMA, database) as tx:
            yield tx

    def load_schema(
        self,
        schema_path: Path,
        database: Optional[str] = None,
    ) -> None:
        """Load a TypeQL schema from file.

        Args:
            schema_path: Path to the TypeQL schema file.
            database: Database name. Uses config default if not provided.
        """
        schema_content = schema_path.read_text()
        with self.schema_transaction(database) as tx:
            tx.query(schema_content).resolve()

    def execute_query(
        self,
        query: str,
        database: Optional[str] = None,
        transaction_type: TransactionType = TransactionType.WRITE,
    ) -> list[Any]:
        """Execute a TypeQL query and return results.

        Args:
            query: The TypeQL query to execute.
            database: Database name. Uses config default if not provided.
            transaction_type: Type of transaction to use.

        Returns:
            List of query results.
        """
        with self.transaction(transaction_type, database) as tx:
            result = tx.query(query).resolve()
            if hasattr(result, "__iter__"):
                return list(result)
            return []

    def setup_database(
        self,
        schema_path: Path,
        database: Optional[str] = None,
        drop_existing: bool = True,
    ) -> None:
        """Set up a database with schema.

        Args:
            schema_path: Path to the TypeQL schema file.
            database: Database name. Uses config default if not provided.
            drop_existing: If True, drop existing database first.
        """
        self.create_database(database, drop_existing=drop_existing)
        self.load_schema(schema_path, database)
