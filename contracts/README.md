# Contracts and security

<!-- group:start -->
An OpenAPI contract served and called, a SOAP service served and called from its WSDL, and an API protected by Keycloak.

| Example | What you will see | Needs |
|---|---|---|
| [REST code first](rest-code-first/) | The shop's order API written with the REST DSL: GET /orders and GET /orders/{id} answer the orders as JSON (404 for an unknown id), POST /orders binds the JSON of a new order to a Java record and answers 201 (400 without lines), and the API description generated from the operations is served at /openapi. | nothing |
| [OpenAPI server](openapi-server/) | The stock API contract first: stock-api.json is the OpenAPI contract, the REST DSL serves its three operations on port 8080 with request validation, GET /stock/{sku} answers from a file or 404, POST /stock/{sku}/reserve answers 200, 409 when the stock is short or 400 for a bad reservation, and /openapi serves the contract. | nothing |
| [OpenAPI client](openapi-client/) | The picking desk reserves stock for every order line by calling the stock API by contract: rest-openapi turns the operationId reserveStock into the HTTP call from stock-api.json; the log shows each reservation and one 409 for the cap that is out of stock. Needs the openapi-server example running. | `contracts/openapi-server` running first |
| [SOAP facade](soap-facade/) | The shop's old SOAP clients keep calling getOrder: soap-source serves the order service from orders.wsdl at /services/orders on port 8080, and the route answers each call from the shop's JSON order API with bodyFormat json, so no XML is mapped by hand; an unknown order gets the fault orderNotFound that the WSDL declares. | nothing |
| [SOAP client](soap-client/) | The shop checks its orders with an old SOAP order service: soap-action calls getOrder from orders.wsdl once for each order with bodyFormat json, and the log shows the status of each order; the order the service does not have gets its fault, which faultAsBody passes to the route instead of failing the message. The order service is a soap-source route in the same example. | nothing |
| [Keycloak security](keycloak-security-rest/) | Two HTTP endpoints on port 8081: the public one answers everyone, the protected one requires a bearer token from a Keycloak started with camel infra whose user has the admin role, otherwise 403; the realm, client and users are created in the Keycloak console as the README describes. | `camel infra run keycloak` |

Start with [REST code first](rest-code-first/); the examples read best in the order above, each one building on what the one before it set up.

Every example has a README that says what you will see, how it works, how to build it step by step and what to try changing; the ones with a `test/` directory also say how to run their test with `camel test run`.
<!-- group:end -->
