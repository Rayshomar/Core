# Deployment Configuration

This project uses Docker and GitHub Actions for automated deployment.

## Prerequisites

### GitHub Secrets

Configure the following secrets in your GitHub repository (Settings → Secrets and variables → Actions):

**Secrets:**

- `SSH_PASSWORD`: Password for SSH connection to deployment server
- `DB_USERNAME`: PostgreSQL database username (runtime)
- `DB_PASSWORD`: PostgreSQL database password (runtime)

**Variables:**

- `SSH_USERNAME`: SSH username for deployment server
- `SSH_PORT`: SSH port (optional, defaults to 22)

## Configuration

### Database Connection

The application connects to PostgreSQL using the `DATABASE_URL` environment variable with format:

```
postgresql://USERNAME:PASSWORD@IP:PORT/DATABASE_NAME
```

**Static values (hardcoded in deployment):**

- IP: `172.200.200.50`
- Port: `5432`
- Database: `crypto_db`

**Runtime values (from GitHub Secrets):**

- Username: `${{ secrets.DB_USERNAME }}`
- Password: `${{ secrets.DB_PASSWORD }}`

### Docker Registry

- Registry: `172.200.200.50:5000`
- Image: `rayshomar-cryptoapi`

### Deployment Server

- Host: `172.200.200.40`
- Application Port: `3000`

## Deployment Workflow

The GitHub Actions workflow automatically:

1. Builds the Docker image on push to `main` branch
2. Pushes to the Docker registry at `172.200.200.50:5000`
3. SSHs into `172.200.200.40` using appleboy/ssh-action
4. Pulls the latest image
5. Stops the old container and starts a new one on port 3000
6. Cleans up old images

## Manual Deployment

To manually trigger deployment:

1. Go to Actions tab in GitHub
2. Select "Build and Deploy" workflow
3. Click "Run workflow"

## Local Docker Build

```bash
docker build -t rayshomar-cryptoapi:local .
docker run -p 3000:3000 \
  -e DATABASE_URL="postgresql://username:password@172.200.200.50:5432/crypto_db" \
  rayshomar-cryptoapi:local
```

## Notes

- The application listens on port 4591 internally but is mapped to port 3000 externally
- Database credentials are injected at runtime for security
- The deployment uses `--restart unless-stopped` for automatic recovery
