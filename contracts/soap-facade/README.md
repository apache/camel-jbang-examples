# SOAP facade

The shop's order service used to be a SOAP web service, and some old clients still call it. The orders now live
behind a JSON API. This example keeps the old clients working: the `soap-source` Kamelet serves the order service
from its WSDL, `orders.wsdl`, and the route answers each SOAP call from the JSON API. With `bodyFormat: json` the
route gets the request as JSON and answers with JSON, so no XML is mapped by hand.

## What you will see

```text
INFO ... soap-facade.camel.yaml:13 : SOAP getOrder: {"orderId":"ORD-1002"}
INFO ... soap-facade.camel.yaml:60 : Order ORD-1002 answered from the order API
INFO ... soap-facade.camel.yaml:13 : SOAP getOrder: {"orderId":"ORD-9999"}
INFO ... soap-facade.camel.yaml:37 : Order ORD-9999 not found: the client gets the fault orderNotFound
```

and the answers the old clients get:

```shell
$ curl -H 'Content-Type: text/xml' -d '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><s:getOrder xmlns:s="http://camel.apache.org/examples/shop"><s:orderId>ORD-1002</s:orderId></s:getOrder></soap:Body></soap:Envelope>' http://localhost:8080/services/orders
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><tns:getOrderResponse xmlns:tns="http://camel.apache.org/examples/shop"><tns:order><tns:orderId>ORD-1002</tns:orderId><tns:customer>C-207</tns:customer><tns:country>DE</tns:country><tns:status>paid</tns:status><tns:line><tns:sku>CAMEL-MUG</tns:sku><tns:qty>3</tns:qty><tns:price>9.5</tns:price></tns:line></tns:order></tns:getOrderResponse></soap:Body></soap:Envelope>

$ curl -H 'Content-Type: text/xml' -d '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><s:getOrder xmlns:s="http://camel.apache.org/examples/shop"><s:orderId>ORD-9999</s:orderId></s:getOrder></soap:Body></soap:Envelope>' http://localhost:8080/services/orders
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>soap:Client</faultcode><faultstring>Order ORD-9999 not found</faultstring><detail><orderNotFound xmlns="http://camel.apache.org/examples/shop"><orderId>ORD-9999</orderId></orderNotFound></detail></soap:Fault></soap:Body></soap:Envelope>
```

The fault comes with HTTP status 500, as SOAP 1.1 says.

## Install Camel CLI

Install [JBang](https://www.jbang.dev/download/) and the Camel CLI as described in the
[root README](../../README.md#install-the-camel-cli); `camel --version` confirms the install.

## Run it

```shell
camel run *
```

The service is at `http://localhost:8080/services/orders`, and its WSDL at
`http://localhost:8080/services/orders?wsdl`. The JSON API it calls is in the same example:
`curl http://localhost:8080/api/orders/ORD-1002` answers the same order as JSON.
Stop the example with `ctrl` + `c`.

## How it works

- `orders-api.camel.yaml` is the order API of today: `GET /api/orders/{id}` answers an order of `orders.json` as
  JSON, or 404 with `{"error": "unknown order <id>"}`. In a real shop it runs somewhere else.
- `soap-facade.camel.yaml` starts with `kamelet:soap-source`. `path: /orders` serves the service under `/services`
  on the HTTP server of the integration (`camel.server.port` in `application.properties`), and
  `wsdlURL: orders.wsdl` is the contract: the service, its one operation `getOrder`, the XML of the request and the
  answer, and the fault `orderNotFound`. No Java classes are generated from the WSDL.
- With `bodyFormat: json` the request arrives as `{"orderId":"ORD-1002"}`: JSON typed by the XML schema of the WSDL.
  The route answers with JSON of the same kind, `{"order": {...}}`, and `soap-source` writes the XML of
  `getOrderResponse` from it, with the namespace and the element order of the schema. `qty` is a number and
  `price` a decimal there, as the schema says, and `line` can repeat, so it is a JSON array.
- `jq` reads the order id from the request into a variable, and maps the answer of the order API to the shape the
  WSDL wants: the API calls the lines `lines`, the WSDL calls each one `line`.
- The headers of the SOAP call are removed before the call to the order API, and `httpMethod: GET` makes it a GET:
  the body still holds the request, which would make it a POST.
- For a 404 the route answers the fault that the WSDL declares: the header `SoapFault` is its text, `SoapFaultCode`
  its code (`Client`: the client asked for something the service does not have), and the body is its detail, the
  XML of `orderNotFound`. This also works with `bodyFormat: json`, as the detail is XML text.

## Build it step by step

1. Look at the contract: `camel generate wsdl orders.wsdl` lists the service, its port and address, and the
   operation `getOrder` with its fault. `camel generate wsdl orders.wsdl --samples` prints a request envelope and
   the `curl` command that sends it.
2. A route from `kamelet:soap-source` with `path: /orders` and `wsdlURL: orders.wsdl` that logs the body and answers
   with a fixed order as XML. Send the sample request: the answer is the SOAP response.
3. Add `bodyFormat: json`: the log shows the request as JSON, and the route answers with a fixed order as JSON.
4. Add `orders-api.camel.yaml` and call it from the facade with `toD` for the order id of the request, mapping its
   answer with `jq`.
5. Answer the fault `orderNotFound` when the order API answers 404.

## Try changing

- Require a login: set `wsSecurityUsername` and `wsSecurityPassword` on `soap-source`, and the service accepts only
  calls with a WS-Security UsernameToken with that user and password. The `soap-client` example shows how a client
  sends one.
- Send a request that the schema does not allow, such as `<s:orderNo>` in place of `<s:orderId>`: the service
  answers with the fault `tag name "orderNo" is not allowed. Possible tag names are: <orderId>` before the route
  sees it, as `schemaValidation` is on by default.
- Make the route fail, for example by pointing the call at a port where no API runs: the client gets a fault with
  the text `Exchange processing failed`, which does not say why, and the log of the integration has the cause.
- Serve SOAP 1.2: give the WSDL a SOAP 1.2 binding (`xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap12/"`) and
  `soap-source` serves what the WSDL says.

## Good to know

- There is no login unless `wsSecurityUsername` and `wsSecurityPassword` are set. Protect the address with your
  network too.
- A request with a DOCTYPE is refused. While `schemaValidation` is on (the default), so is a request or an answer that
  does not match the XML schema of the WSDL.
- The `soap-source` and `soap-action` Kamelets are new in Camel 4.24, and Preview.

## Integration testing

The example comes with a test in the [Citrus](https://citrusframework.org/) YAML DSL,
`test/soap-facade.citrus.it.yaml`, which the Camel CLI runs:

```shell
camel test run test/soap-facade.citrus.it.yaml
```

The test starts the example, calls `getOrder` for ORD-1002 and for ORD-9999 as an old SOAP client would, and checks
the answer and the fault.

## Help and contributions

If you hit any problem using Camel or have some feedback, then please
[let us know](https://camel.apache.org/community/support/).

We also love contributors, so
[get involved](https://camel.apache.org/community/contributing/) :-)

The Camel riders!
