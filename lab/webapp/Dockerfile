# Lab web application for the web stage (lab/webapp/app.py; MODE=weak or hard).
FROM python:3.13-slim-bookworm
COPY app.py /srv/app.py
RUN echo intact > /srv/state
EXPOSE 80
CMD ["python", "-u", "/srv/app.py"]
