-- One schema per profile so profiles never share tables (compose also gives each profile its own project + volume).
CREATE SCHEMA IF NOT EXISTS standard;
CREATE SCHEMA IF NOT EXISTS fixed;
CREATE SCHEMA IF NOT EXISTS d_missing_validation;
CREATE SCHEMA IF NOT EXISTS e_nonce_bias;
CREATE SCHEMA IF NOT EXISTS f_vulnerable_build;
CREATE SCHEMA IF NOT EXISTS g_weak_policy;
