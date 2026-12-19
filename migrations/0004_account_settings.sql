ALTER TABLE at_users
  ADD COLUMN preferences JSON NULL,
  ADD COLUMN totp_secret JSON NULL,
  ADD COLUMN totp_last_step BIGINT NULL;
