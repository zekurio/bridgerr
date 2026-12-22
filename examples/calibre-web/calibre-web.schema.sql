-- What the adapter uses from the app.db of Calibre-Web 0.6.27. The real settings
-- table has about 100 more columns.
CREATE TABLE user (
	id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
	name VARCHAR(64),
	email VARCHAR(120),
	role SMALLINT,
	password VARCHAR,
	kindle_mail VARCHAR(120),
	locale VARCHAR(2),
	sidebar_view INTEGER,
	default_language VARCHAR(3),
	denied_tags VARCHAR,
	allowed_tags VARCHAR,
	denied_column_value VARCHAR,
	allowed_column_value VARCHAR,
	view_settings JSON,
	kobo_only_shelves_sync INTEGER,
	UNIQUE (name),
	UNIQUE (email)
);
CREATE TABLE user_session (
	id INTEGER NOT NULL,
	user_id INTEGER,
	session_key VARCHAR,
	random VARCHAR,
	expiry INTEGER,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES user (id)
);
CREATE TABLE remote_auth_token (
	id INTEGER NOT NULL,
	auth_token VARCHAR,
	user_id INTEGER,
	verified BOOLEAN,
	expiration DATETIME,
	token_type INTEGER,
	request_ip VARCHAR,
	request_user_agent VARCHAR,
	PRIMARY KEY (id),
	UNIQUE (auth_token),
	FOREIGN KEY(user_id) REFERENCES user (id)
);
CREATE TABLE shelf (
	id INTEGER NOT NULL,
	uuid VARCHAR,
	name VARCHAR,
	is_public INTEGER,
	user_id INTEGER,
	kobo_sync BOOLEAN,
	created DATETIME,
	last_modified DATETIME,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES user (id)
);
CREATE TABLE shelf_archive (
	id INTEGER NOT NULL,
	uuid VARCHAR,
	user_id INTEGER,
	last_modified DATETIME,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES user (id)
);
CREATE TABLE book_shelf_link (
	id INTEGER NOT NULL,
	book_id INTEGER,
	"order" INTEGER,
	shelf INTEGER,
	date_added DATETIME,
	PRIMARY KEY (id),
	FOREIGN KEY(shelf) REFERENCES shelf (id)
);
CREATE TABLE book_read_link (
	id INTEGER NOT NULL,
	book_id INTEGER,
	user_id INTEGER,
	read_status INTEGER NOT NULL,
	last_modified DATETIME,
	last_time_started_reading DATETIME,
	times_started_reading INTEGER NOT NULL,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES user (id)
);
CREATE TABLE bookmark (
	id INTEGER NOT NULL,
	user_id INTEGER,
	book_id INTEGER,
	format VARCHAR COLLATE "NOCASE",
	bookmark_key VARCHAR,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES user (id)
);
CREATE TABLE archived_book (
	id INTEGER NOT NULL,
	user_id INTEGER,
	book_id INTEGER,
	is_archived BOOLEAN,
	last_modified DATETIME,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES user (id)
);
CREATE TABLE downloads (
	id INTEGER NOT NULL,
	book_id INTEGER,
	user_id INTEGER,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES user (id)
);
CREATE TABLE kobo_synced_books (
	id INTEGER NOT NULL,
	user_id INTEGER,
	book_id INTEGER,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES user (id)
);
CREATE TABLE kobo_reading_state (
	id INTEGER NOT NULL,
	user_id INTEGER,
	book_id INTEGER,
	last_modified DATETIME,
	priority_timestamp DATETIME,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES user (id)
);
CREATE TABLE kobo_bookmark (
	id INTEGER NOT NULL,
	kobo_reading_state_id INTEGER,
	last_modified DATETIME,
	location_source VARCHAR,
	location_type VARCHAR,
	location_value VARCHAR,
	progress_percent FLOAT,
	content_source_progress_percent FLOAT,
	PRIMARY KEY (id),
	FOREIGN KEY(kobo_reading_state_id) REFERENCES kobo_reading_state (id)
);
CREATE TABLE kobo_statistics (
	id INTEGER NOT NULL,
	kobo_reading_state_id INTEGER,
	last_modified DATETIME,
	remaining_time_minutes INTEGER,
	spent_reading_minutes INTEGER,
	PRIMARY KEY (id),
	FOREIGN KEY(kobo_reading_state_id) REFERENCES kobo_reading_state (id)
);
CREATE TABLE settings (
	id INTEGER NOT NULL,
	config_default_show SMALLINT,
	config_default_language VARCHAR(3),
	config_default_locale VARCHAR(2),
	config_denied_tags VARCHAR,
	config_allowed_tags VARCHAR,
	config_denied_column_value VARCHAR,
	config_allowed_column_value VARCHAR,
	config_password_policy BOOLEAN,
	config_password_min_length INTEGER,
	config_password_number BOOLEAN,
	config_password_lower BOOLEAN,
	config_password_upper BOOLEAN,
	config_password_character BOOLEAN,
	config_password_special BOOLEAN,
	PRIMARY KEY (id)
);
