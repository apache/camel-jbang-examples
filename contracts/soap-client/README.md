# SOAP client

The shop still has to ask an old SOAP order service about its orders. This example calls it from a route: the
`soap-action` Kamelet calls the operation `getOrder` of `orders.wsdl` once for each order, and the route logs what
the service answered. With `bodyFormat: json` the route sends and gets JSON, and with `faultAsBody: true` a fault
of the service does not fail the message: the route gets the fault and goes on with the next order.

The old order service is part of the example, so it needs no SOAP server of its own: `order-service.camel.yaml`
serves `getOrder` with the `soap-source` Kamelet, as the `soap-facade` example does.

## What you will see

```text
INFO ... order-status.camel.yaml:55 : Order ORD-1001 for customer C-482 is paid, with 2 line(s)
INFO ... order-status.camel.yaml:55 : Order ORD-1002 for customer C-207 is paid, with 1 line(s)
INFO ... order-status.camel.yaml:55 : Order ORD-1003 for customer C-134 is pending, with 3 line(s)
INFO ... order-status.camel.yaml:45 : Order ORD-1004: the order service answered with the fault: Order ORD-1004 not found
```

## Install Camel CLI

Install [JBang](https://www.jbang.dev/download/) and the Camel CLI as described in the
[root README](../../README.md#install-the-camel-cli); `camel --version` confirms the install.

## Run it

```shell
camel run *
```

The orders are checked once, 3 seconds after the start, so that the order service is up. Stop the example with
`ctrl` + `c`.

## How it works

- `order-status.camel.yaml` splits the order ids and sends `{"orderId": "ORD-1001"}` and so on to
  `kamelet:soap-action`. `wsdlURL: orders.wsdl` and `operation: getOrder` say what to call, and `address` where:
  without it, the address in the WSDL is used.
- With `bodyFormat: json` the Kamelet writes the XML request of `getOrder` from the JSON, as the schema of the WSDL
  describes it, and turns the XML answer back into JSON: `{"order": {"orderId": "ORD-1001", ..., "line": [...]}}`.
  `qty` is a number and `price` a decimal there, and `line` is a JSON array, as it can repeat.
- `jq` takes the order out of the answer into a variable as a `java.util.Map`, so the log can read
  `${variable.order[customer]}` and `${variable.order[line].size()}`.
- With `faultAsBody: true`, a fault of the service sets the headers `SoapFault` (its text) and `SoapFaultCode` (its
  code), and the body is the detail of the fault: here the XML of `orderNotFound`. The `choice` logs the fault and
  the split goes on. Without `faultAsBody` the fault fails the message, as any error would.
- `order-service.camel.yaml` is the old service: `soap-source` with `bodyFormat: json` reads the order id, looks the
  order up in `orders.json`, and answers it, or the fault `orderNotFound` that the WSDL declares.

## Build it step by step

1. Start with the service: `order-service.camel.yaml`, as in the `soap-facade` example.
   `camel generate wsdl orders.wsdl` lists what it offers.
2. A timer route that sends one order id as JSON to `kamelet:soap-action` with `operation: getOrder` and
   `bodyFormat: json`, and logs the body.
3. Split a list of order ids and log the customer and the status of each order.
4. Add an order id that the service does not have: the fault fails the message. Add `faultAsBody: true` and log
   the fault instead.

## Try changing

- Leave out `bodyFormat: json` on `soap-action`: the route then sends and gets the XML of the operation's element,
  such as `<getOrder xmlns="http://camel.apache.org/examples/shop"><orderId>ORD-1001</orderId></getOrder>`.
- Require a login on the service and send it from the client: set `wsSecurityUsername: shop` and
  `wsSecurityPassword: secret` on both `soap-source` and `soap-action`, and the calls work as before. Give the client
  a wrong password, and every call gets the fault
  `A security error was encountered when verifying the message`, which the route logs and goes on.
- Point `address` at a port where nothing runs, and see the connection error fail the message.

## Good to know

- A route that catches the fault of `soap-action` by its class name, `org.apache.cxf.binding.soap.SoapFault`,
  needs the dependency `camel:cxf-soap`. With `faultAsBody: true`, as here, it does not.
- The `soap-source` and `soap-action` Kamelets are new in Camel 4.24, and Preview.

## Integration testing

The example comes with a test in the [Citrus](https://citrusframework.org/) YAML DSL,
`test/soap-client.citrus.it.yaml`, which the Camel CLI runs:

```shell
camel test run test/soap-client.citrus.it.yaml
```

The test starts the example and checks the log lines of the orders and of the fault.

## Help and contributions

If you hit any problem using Camel or have some feedback, then please
[let us know](https://camel.apache.org/community/support/).

We also love contributors, so
[get involved](https://camel.apache.org/community/contributing/) :-)

The Camel riders!
