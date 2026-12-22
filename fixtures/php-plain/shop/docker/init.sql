-- Orange fixture php-plain/shop: schema and test data (D48). The password
-- hashes are of fixture-only test passwords (<name>-fixture-pass).
-- Author: Rhythm113
CREATE TABLE users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  name VARCHAR(50) NOT NULL UNIQUE,
  hash VARCHAR(255) NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'user',
  theme VARCHAR(20) NOT NULL DEFAULT 'light',
  email VARCHAR(100) NOT NULL DEFAULT ''
);
INSERT INTO users (id, name, hash, role, email) VALUES
  (1, 'alice', '$2y$12$Cm3bA0vnOWsvSy2FFtTJ5eKwz.F6Wta.eK18s6jsAA3cmuDM/it3e', 'user', 'alice@example.org'),
  (2, 'bob', '$2y$12$TwHz4DmczCiu/pvCuqb/ruugYmGQTBpZO8hhuh1O7o6t3yfRHuueW', 'user', 'bob@example.org'),
  (3, 'carol', '$2y$12$CrWpHd/vlngDTnk1b9q46eQ0Qs/0iTcP5sO0p4JuqxpNMmbbcYcFe', 'user', 'carol@example.org'),
  (4, 'admin', '$2y$12$UW62..SnHGOjAmznzrfspuQeT7pZs2E0274n9GD88Nu37wdbKX7Vy', 'admin', 'admin@example.org');
CREATE TABLE products (id INT PRIMARY KEY, sku VARCHAR(20) NOT NULL, name VARCHAR(100) NOT NULL);
INSERT INTO products VALUES (1, 'SKU1', 'Orange Juice'), (2, 'SKU2', 'Apple Pie');
CREATE TABLE orders (
  id INT PRIMARY KEY AUTO_INCREMENT,
  product_id INT NOT NULL,
  qty INT NOT NULL,
  note VARCHAR(200) NOT NULL DEFAULT '',
  status VARCHAR(20) NOT NULL DEFAULT 'open',
  month VARCHAR(7) NOT NULL DEFAULT '2026-01',
  user_id INT NOT NULL DEFAULT 0
);
INSERT INTO orders (id, product_id, qty, note, status, month, user_id) VALUES
  (1, 1, 2, 'alice order', 'open', '2026-01', 1),
  (2, 2, 1, 'bob secret order', 'closed', '2026-02', 2);
CREATE TABLE invoices (id INT PRIMARY KEY, number VARCHAR(20) NOT NULL, user_id INT NOT NULL);
INSERT INTO invoices VALUES (1, 'INV-ALICE-1', 1), (2, 'INV-BOB-1', 2);
