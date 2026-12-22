CREATE TABLE public.incidents (
    id SERIAL NOT NULL,
    incident_id uuid NOT NULL,
    srcip character varying(45) NOT NULL,
    target_agent character varying(100),
    alert_count integer,
    risk character varying(20),
    max_level integer,
    rule_ids text,
    descriptions text,
    first_seen timestamp without time zone,
    last_seen timestamp without time zone,
    duration_seconds numeric,
    created_at timestamp without time zone DEFAULT now(),
    CONSTRAINT incidents_pkey PRIMARY KEY (id),
    CONSTRAINT incidents_incident_id_key UNIQUE (incident_id)
);

CREATE TABLE response_actions (
    id SERIAL PRIMARY KEY,
    action_time TIMESTAMP DEFAULT NOW(),
    category VARCHAR(50),
    risk VARCHAR(20),
    target VARCHAR(100),
    action_type VARCHAR(50),
    duration_minutes INT,
    status VARCHAR(20) DEFAULT 'ACTIVE'
);
