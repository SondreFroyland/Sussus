-- Lab database for /app/invoice (lab/webapp/app.py): many rows, so a delay that
-- ran once per row would take far longer than the probe's 2 seconds.
CREATE TABLE orders (id INT PRIMARY KEY, item TEXT NOT NULL, total INT NOT NULL);
INSERT INTO orders SELECT g, 'item' || g, g % 50 FROM generate_series(1, 2000) AS g;
