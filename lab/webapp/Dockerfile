# Lab web application for the web stage (lab/webapp/app.py; MODE=weak or hard).
FROM python:3.13-slim-bookworm
# Pure-Python database drivers for /app/user (MariaDB) and /app/order (PostgreSQL).
RUN pip install --no-cache-dir PyMySQL==1.2.4 pg8000==1.31.7
COPY files/ /srv/files/
COPY app.py /srv/app.py
RUN echo intact > /srv/state
EXPOSE 80
CMD ["python", "-u", "/srv/app.py"]
