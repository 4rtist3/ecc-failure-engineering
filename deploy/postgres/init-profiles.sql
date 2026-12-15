-- One schema per profile so standard/vulnerable/fixed never share tables.
CREATE SCHEMA IF NOT EXISTS standard;
CREATE SCHEMA IF NOT EXISTS vulnerable;
CREATE SCHEMA IF NOT EXISTS fixed;
