#!/bin/bash

# Integration Test Runner Script
# This script helps set up and run the integration test

set -e

echo "========================================"
echo "Rayshomar CryptoAPI Integration Test"
echo "========================================"
echo ""

# Check if database is running
echo "Checking if PostgreSQL is running..."
if ! docker ps | grep -q postgres; then
    echo "⚠️  PostgreSQL not running. Starting database..."
    cd devDB
    docker-compose up -d
    cd ..
    echo "✓ Database started"
    echo "⏳ Waiting 5 seconds for database to be ready..."
    sleep 5
else
    echo "✓ PostgreSQL is running"
fi

# Check if server is running
echo ""
echo "Checking if API server is running on port 4591..."
if ! lsof -i:4591 > /dev/null 2>&1 && ! netstat -tuln 2>/dev/null | grep -q ":4591 "; then
    echo "⚠️  API server is NOT running!"
    echo ""
    echo "Please start the server in another terminal with:"
    echo "  cargo run --release"
    echo ""
    echo "Then run this script again."
    exit 1
else
    echo "✓ API server is running"
fi

# Clean up test data (optional)
echo ""
read -p "Do you want to clean election 999 from database first? (y/N): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "Cleaning test data..."
    PGPASSWORD=${POSTGRES_PASSWORD:-password} psql -h localhost -U ${POSTGRES_USER:-postgres} -d ${POSTGRES_DB:-election_db} -c "DELETE FROM election WHERE external_election_id = 999;" 2>/dev/null || echo "No existing data to clean"
    echo "✓ Test data cleaned"
fi

# Run the test
echo ""
echo "========================================"
echo "Running Integration Test..."
echo "========================================"
echo ""

cargo test --test integration_test -- --nocapture

echo ""
echo "========================================"
echo "Test completed!"
echo "========================================"
