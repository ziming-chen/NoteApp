FROM python:3.11-slim

WORKDIR /app

# iputils-ping so the admin "test the server" tool can actually ping a host.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

# The app gets its own user and one folder it may write to: its log.
# No config file full of passwords and no dump of password hashes are created at
# all: a file that does not exist cannot leak (flaws #6 and #13 closed here).
RUN useradd --system --no-create-home notesapp \
    && mkdir -p /var/log/notesapp \
    && touch /var/log/notesapp/app.log \
    && chown -R notesapp:notesapp /var/log/notesapp \
    && chmod 0750 /var/log/notesapp \
    && chmod 0640 /var/log/notesapp/app.log

# Everything after this line runs as notesapp, not root.
USER notesapp

EXPOSE 5000

CMD ["python", "app.py"]
