--
-- PostgreSQL database dump
--
-- Sussus lab: a dummy dump, nothing real in here.

CREATE TABLE public.orders (
    id integer NOT NULL,
    item text NOT NULL
);

COPY public.orders (id, item) FROM stdin;
1	lab-dummy-item
\.
