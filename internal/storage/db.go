package storage

import (
	"database/sql"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

// OpenDatabase opens VCoder Cloud's primary SQL connection pool (PostgreSQL when
// pgDSN is non-empty, SQLite otherwise). The application owns the returned *sql.DB
// and passes it explicitly to TaskStore and Store.
func OpenDatabase(pgDSN, sqlitePath string) (*sql.DB, Dialect, error) {
	if strings.TrimSpace(pgDSN) != "" {
		db, err := sql.Open("pgx", pgDSN)
		if err != nil {
			return nil, "", err
		}
		db.SetMaxOpenConns(32)
		db.SetMaxIdleConns(8)
		return db, DialectPostgres, nil
	}
	db, err := sql.Open("sqlite", sqlitePath)
	if err != nil {
		return nil, "", err
	}
	db.SetMaxOpenConns(1)
	return db, DialectSQLite, nil
}
