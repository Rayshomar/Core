# OpenAPI Documentation Guide

## Overview

This project now includes OpenAPI (Swagger) documentation powered by `utoipa` and `Scalar UI`.

## Accessing the API Documentation

Once the server is running, you can access the interactive API documentation at:

```
http://localhost:4591/docs
```

The Scalar UI provides an interactive interface where you can:

- Browse all available endpoints
- View request/response schemas
- Test API endpoints directly from the browser
- See example requests and responses

## API Endpoints

### Election Management

- `POST /init_key_gen/{election_id}` - Initialize key generation for an election

### Vote Submission

- `POST /verify_vote/{election_id}` - Verify and submit a vote with zero-knowledge proof
- `POST /test_vote/{election_id}` - Submit a test vote (encrypts client-side)

### Homomorphic Computation

- `POST /calc_sum/{election_id}` - Calculate homomorphic sum of votes
- `POST /decrypt_sum/{election_id}` - Decrypt the calculated sum

### Query Endpoints

- `GET /get_keys/{election_id}` - Get public key and CRS for an election
- `GET /get_result/{election_id}` - Get decrypted election results

## Features

- **Interactive UI**: Scalar UI provides a modern, user-friendly interface
- **Schema Documentation**: All request/response models are documented with JSON schemas
- **Tagged Endpoints**: Endpoints are organized by tags (Election, Vote, Computation, Query)
- **Try It Out**: Test endpoints directly from the documentation interface

## Development

The OpenAPI documentation is automatically generated from the route definitions and handler annotations using `utoipa`.

To add documentation to a new endpoint:

1. Add the `#[utoipa::path(...)]` macro above your handler function:

```rust
#[utoipa::path(
    post,
    path = "/your_endpoint/{id}",
    tag = "YourTag",
    params(
        ("id" = i32, Path, description = "Resource ID")
    ),
    request_body = YourRequestType,
    responses(
        (status = 200, description = "Success", body = YourResponseType),
        (status = 404, description = "Not found", body = String)
    )
)]
pub async fn your_handler(...) -> Result<...> {
    // handler implementation
}
```

2. Add the handler to the `paths` list in `src/routes.rs`:

```rust
#[derive(OpenApi)]
#[openapi(
    paths(
        your_handler,  // Add your handler here
        // ... other handlers
    ),
    components(schemas(YourRequestType, YourResponseType))
)]
struct ApiDoc;
```

All models used in request/response types must implement `utoipa::ToSchema` derive macro.
