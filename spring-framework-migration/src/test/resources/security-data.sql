-- Security data for SecurityConfig JDBC authentication
-- Referenced in SecurityConfig.java:175-176

-- Insert test users with plain text passwords (deprecated pattern)
INSERT INTO users (username, password, enabled) VALUES ('admin', 'admin123', true);
INSERT INTO users (username, password, enabled) VALUES ('user', 'user123', true);
INSERT INTO users (username, password, enabled) VALUES ('api', 'api123', true);

-- Insert authorities/roles
INSERT INTO authorities (username, authority) VALUES ('admin', 'ROLE_ADMIN');
INSERT INTO authorities (username, authority) VALUES ('admin', 'ROLE_USER');
INSERT INTO authorities (username, authority) VALUES ('user', 'ROLE_USER');
INSERT INTO authorities (username, authority) VALUES ('api', 'API_ACCESS');
INSERT INTO authorities (username, authority) VALUES ('api', 'READ_ONLY');