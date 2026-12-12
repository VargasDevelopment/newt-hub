FROM postgres:17.11-bookworm@sha256:665dc7b37ac52a17e298511414c21d23ffa4e6a6ef6225b3e5d59c7afb35e994

# Railway volumes may contain lost+found at the mount root.
ENV PGDATA=/var/lib/postgresql/data/pgdata \
    POSTGRES_DB=hub \
    POSTGRES_INITDB_ARGS="--locale=C --encoding=UTF8 --data-checksums"
COPY init-roles.sql /docker-entrypoint-initdb.d/
COPY grant-roles.sql /usr/local/share/newt-hub/
COPY --chmod=0755 start-postgres.sh /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/start-postgres.sh"]
CMD ["postgres", "-c", "shared_buffers=64MB", "-c", "max_connections=20", \
     "-c", "work_mem=4MB", "-c", "maintenance_work_mem=64MB", "-c", "max_wal_size=256MB", \
     "-c", "wal_level=minimal", "-c", "max_wal_senders=0", "-c", "autovacuum=on", \
     "-c", "client_connection_check_interval=250ms", "-c", "fsync=on", \
     "-c", "synchronous_commit=on", "-c", "full_page_writes=on"]
