// Package migrations holds the device sessions tables' migrations.
//
// The migrations carry the names and produce the schema of the PHP package
// kirchdev/laravel-device-sessions for the same settings, so a Laravel
// application and a Go application can share one database and count each
// other's migrations as run.
//
// devicesessions.New registers them with the settings it read; a package or
// application that lists migrations itself uses [All] for the defaults or
// [For] for its own settings.
package migrations

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// Schema is the part of the settings the migrations write into the tables.
// Key types are "id", "uuid" or "ulid".
type Schema struct {
	UsersTable          string
	DevicesTable        string
	RememberTokensTable string
	UserForeignKey      string
	PrimaryKey          string
	UserKey             string
}

// Default is the schema of the default settings.
var Default = Schema{
	UsersTable:          "users",
	DevicesTable:        "user_devices",
	RememberTokensTable: "user_device_remember_tokens",
	UserForeignKey:      "user_id",
	PrimaryKey:          "id",
	UserKey:             "id",
}

// All are the migrations for the default settings.
var All = For(Default)

// For returns the migrations for s. Their names start with Laravel's sentinel
// date and a sequence, which orders them: the remember-tokens table's foreign
// key needs the devices table first. Never rename one, or a database that ran
// it runs it again; a new migration takes the next sequence.
func For(s Schema) []db.Migration {
	return []db.Migration{
		{Name: "0001_01_01_000001_create_user_devices_table", Run: s.createUserDevicesTable},
		{Name: "0001_01_01_000002_create_user_device_remember_tokens_table", Run: s.createUserDeviceRememberTokensTable},
	}
}

func (s Schema) createUserDevicesTable(ctx context.Context) error {
	return schema.Create(ctx, s.DevicesTable, func(table *schema.Blueprint) {
		primaryKey(table, "id", s.PrimaryKey)
		keyColumn(table, s.UserForeignKey, s.UserKey)

		table.String("type")
		table.String("os_family").Nullable()
		table.String("name")
		table.Text("user_agent").Nullable()
		table.String("ip_address").Length(45).Nullable()
		table.Timestamp("last_used_at").Nullable().Index()
		table.Timestamp("last_seen_at").Nullable().Index()
		table.Timestamp("revoked_at").Nullable().Index()
		table.Timestamps()

		table.Foreign(s.UserForeignKey).References(s.UsersTable, "id").CascadeOnDelete()

		// Fixed names, whatever the table is called, so both packages
		// create, and look for, the same indexes.
		table.Index(s.UserForeignKey, "type").Name("user_devices_user_type_index")
		table.Index(s.UserForeignKey).Name("user_devices_user_index")
		table.Index("os_family").Name("user_devices_os_family_index")
	})
}

func (s Schema) createUserDeviceRememberTokensTable(ctx context.Context) error {
	return schema.Create(ctx, s.RememberTokensTable, func(table *schema.Blueprint) {
		primaryKey(table, "id", s.PrimaryKey)
		keyColumn(table, "user_device_id", s.PrimaryKey)

		table.String("token_hash").Index()
		table.Timestamp("expires_at").Nullable().Index()
		table.Timestamp("last_used_at").Nullable()
		table.Timestamp("revoked_at").Nullable().Index()
		table.Timestamps()

		table.Foreign("user_device_id").References(s.DevicesTable, "id").CascadeOnDelete()

		table.Index("user_device_id").Name("remember_tokens_device_index")
	})
}

// primaryKey adds the key column for the key type: an auto-increment big
// integer, or a UUID or ULID the package generates.
func primaryKey(table *schema.Blueprint, column, keyType string) {
	switch keyType {
	case "uuid":
		table.UUID(column).Primary()
	case "ulid":
		table.ULID(column).Primary()
	default:
		table.BigIncrements(column)
	}
}

// keyColumn adds a column that holds another table's key of the key type.
func keyColumn(table *schema.Blueprint, column, keyType string) {
	switch keyType {
	case "uuid":
		table.ForeignUUID(column)
	case "ulid":
		table.ForeignULID(column)
	default:
		table.ForeignID(column)
	}
}
