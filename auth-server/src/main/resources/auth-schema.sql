CREATE TABLE IF NOT EXISTS users (
  id VARCHAR(40) PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  display_name VARCHAR(100) NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  roles VARCHAR(255) NOT NULL,
  sample BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS clients (
  client_id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  secret_hash VARCHAR(64),
  redirect_uris VARCHAR(2000) NOT NULL,
  grants VARCHAR(255) NOT NULL,
  scopes VARCHAR(1000) NOT NULL,
  dpop_required BOOLEAN NOT NULL,
  first_party BOOLEAN NOT NULL,
  access_ttl INT NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_codes (
  code_hash VARCHAR(64) PRIMARY KEY,
  family_id VARCHAR(40) NOT NULL,
  client_id VARCHAR(64) NOT NULL,
  user_id VARCHAR(40) NOT NULL,
  redirect_uri VARCHAR(500) NOT NULL,
  scope VARCHAR(1000) NOT NULL,
  challenge VARCHAR(64) NOT NULL,
  nonce VARCHAR(255),
  auth_time BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  used BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash VARCHAR(64) PRIMARY KEY,
  family_id VARCHAR(40) NOT NULL,
  client_id VARCHAR(64) NOT NULL,
  user_id VARCHAR(40) NOT NULL,
  scope VARCHAR(1000) NOT NULL,
  jkt VARCHAR(64),
  expires_at BIGINT NOT NULL,
  used BOOLEAN NOT NULL DEFAULT FALSE,
  revoked BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS refresh_family ON refresh_tokens(family_id);
CREATE TABLE IF NOT EXISTS revoked_grants (family_id VARCHAR(40) PRIMARY KEY, expires_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS revoked_tokens (jti VARCHAR(64) PRIMARY KEY, expires_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS signing_keys (
  kid VARCHAR(64) PRIMARY KEY,
  private_key VARBINARY(512) NOT NULL,
  public_jwk VARCHAR(600) NOT NULL,
  created_at BIGINT NOT NULL,
  activated_at BIGINT,
  retired_at BIGINT
);
CREATE TABLE IF NOT EXISTS sessions (
  id_hash VARCHAR(64) PRIMARY KEY,
  user_id VARCHAR(40) NOT NULL,
  auth_time BIGINT NOT NULL,
  expires_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS consents (
  user_id VARCHAR(40) NOT NULL,
  client_id VARCHAR(64) NOT NULL,
  scope VARCHAR(1000) NOT NULL,
  PRIMARY KEY (user_id, client_id)
);
CREATE TABLE IF NOT EXISTS audit (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  at BIGINT NOT NULL,
  type VARCHAR(40) NOT NULL,
  subject VARCHAR(64),
  client_id VARCHAR(64),
  detail VARCHAR(300)
);
