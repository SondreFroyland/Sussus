-- Lab database for /app/user (lab/webapp/app.py): many rows, so a delay that
-- ran once per row would take far longer than the probe's 2 seconds.
CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(40) NOT NULL, orders INT NOT NULL);
INSERT INTO users SELECT seq, CONCAT('user', seq), seq % 7 FROM seq_1_to_2000;
INSERT INTO users VALUES (5000, 'bob', 3);
