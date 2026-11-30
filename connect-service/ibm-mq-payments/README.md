# IBM MQ payments

The shop pays its suppliers with payment orders in XML, which arrive on an IBM MQ queue. Each order is checked against
its XML schema and sent to the bank one transfer at a time. An invalid order and one that keeps failing are parked on
other queues for a person, so they never block the queue.

## What you will see

```text
INFO ... erp.camel.yaml:18 : ERP: payment-001.xml put on DEV.QUEUE.1
INFO ... ibm-mq-payments.camel.yaml:25 : Payment PMT-001 received
INFO ... ibm-mq-payments.camel.yaml:60 : Payment PMT-001: 500.00 EUR to Mug Makers
INFO ... ibm-mq-payments.camel.yaml:60 : Payment PMT-001: 450.00 EUR to Shirt Supply
INFO ... ibm-mq-payments.camel.yaml:60 : Payment PMT-001: 300.00 EUR to Cap Company
INFO ... ibm-mq-payments.camel.yaml:74 : Payment PMT-001: 3 transfer(s) sent to the bank, control sum 1250.00
...
INFO ... ibm-mq-payments.camel.yaml:25 : Payment PMT-002 received
INFO ... ibm-mq-payments.camel.yaml:83 : DEV.QUEUE.2: an invalid payment order, cvc-datatype-valid.1.2.1: '99,50' is not a valid value for 'decimal'.
INFO ... ibm-mq-payments.camel.yaml:43 : Payment PMT-002 is invalid, put on DEV.QUEUE.2
...
INFO ... ibm-mq-payments.camel.yaml:25 : Payment PMT-003 received
WARN ... DeadLetterChannel : Failed delivery for (MessageId: ...) at payments[throwException1] ibm-mq-payments.camel.yaml:52. On delivery attempt: 0 caught: java.lang.IllegalStateException: the bank takes transfers in EUR only
WARN ... DeadLetterChannel : Failed delivery for (MessageId: ...) ... On delivery attempt: 1 caught: ...
WARN ... DeadLetterChannel : Failed delivery for (MessageId: ...) ... On delivery attempt: 2 caught: ...
INFO ... ibm-mq-payments.camel.yaml:90 : DEV.QUEUE.3: payment PMT-003 failed three times and needs a person
...
INFO ... ibm-mq-payments.camel.yaml:25 : Payment PMT-004 received
INFO ... ibm-mq-payments.camel.yaml:60 : Payment PMT-004: 120.00 EUR to Cap Company
INFO ... ibm-mq-payments.camel.yaml:74 : Payment PMT-004: 1 transfer(s) sent to the bank, control sum 120.00
```

## Install Camel CLI

Install [JBang](https://www.jbang.dev/download/) and the Camel CLI as described in the
[root README](../../README.md#install-the-camel-cli); `camel --version` confirms the install.

## Run it

Start an IBM MQ queue manager (the IBM MQ developer image, queue manager QM1 on port 1414), in a terminal of its own:

```shell
camel infra run ibmmq
```

IBM ships this image for x86-64 only. On a Mac with Apple silicon, Docker runs it with Rosetta emulation, which
must be turned on in Docker Desktop; it is slower to start, but works.

Then run the example:

```shell
camel run *
```

This runs the payment routes and a simulated ERP in one app. Stop the example with `ctrl` + `c`, and the queue manager
with `camel infra stop ibmmq`.

## How it works

- `payments/` holds four payment orders. `payment-order.xsd` is a small XML schema with the shape of ISO 20022
  pain.001 (customer credit transfer initiation): a group header with the message id, the number of transactions and
  their control sum, and the credit transfers. PMT-002 writes its amount with a decimal comma, and PMT-003 pays in
  Swedish kronor.
- `erp.camel.yaml` plays the shop's ERP system: it puts each order on the payments queue, one a second.
- The developer image has three queues the app user may use: `DEV.QUEUE.1` for the payments, `DEV.QUEUE.2` for
  invalid orders, and `DEV.QUEUE.3` as the backout queue (`payments.queue`, `errors.queue`, `backout.queue`).
- `application.properties` declares the IBM MQ connection factory as a bean (`camel.beans.mqConnectionFactory`), so
  the payment routes and the ERP can also run as two apps. The `jms` component uses it, with the app user and
  password. `camel.jbang.dependencies` adds the IBM MQ client.
- The `payments` route reads the message id with XPath, then checks the order with the `validator` component. A
  `SchemaValidationException` is caught: the order goes to the errors queue with the first schema error in the header
  `PaymentError`, and `stop` ends the route.
- The bank takes transfers in euro only, so the route fails for another currency. The route's `deadLetterChannel`
  tries a failing order three times, then moves the original message to the backout queue, and the next order is
  processed: one bad order never blocks the queue.
- A `split` with XPath sends each credit transfer on, and the route logs the number of transfers and the control sum.
- The `errors` and `backout` routes read the two parking queues and log what a person would look at.

## Build it step by step

Ask your assistant, or type it yourself, one step at a time, and run after each:

1. An ERP route that puts the files in `payments/` on the IBM MQ queue `DEV.QUEUE.1`, and a route that reads the queue
   and logs the message id of each payment order.
2. Validate each order against `payment-order.xsd`. Put an invalid order on `DEV.QUEUE.2`, with the validation error
   in a header, and log it.
3. A payment in another currency than EUR fails. After three tries, move it to the backout queue `DEV.QUEUE.3`, so it
   does not block the queue, and log what arrives there.
4. Split each payment into its credit transfers, log each one, and log
   "Payment PMT-001: 3 transfer(s) sent to the bank, control sum 1250.00".

## Try changing

- Set `maximumRedeliveries` to 0: PMT-003 goes to the backout queue after one try.
- Remove `useOriginalMessage: true`: the backout queue then gets the message as it was when it failed, not as it
  arrived. Here it is the same, but after a transformation it would not be.
- Fix the amount of PMT-002 to `99.50`: the order is valid, and its transfer is sent.

## Integration testing

The example comes with a test in the [Citrus](https://citrusframework.org/) YAML DSL,
`test/ibm-mq-payments.citrus.it.yaml`, which the Camel CLI runs:

```shell
camel test run test/ibm-mq-payments.citrus.it.yaml
```

The test starts the queue manager itself, runs the payment routes and the ERP as two integrations, and verifies the
sent payments, the invalid one and the backout. CI skips it: the IBM MQ image cannot be pulled reliably from GitHub
Actions, which is why Camel's own IBM MQ tests are off there too.

## Help and contributions

If you hit any problem using Camel or have some feedback, then please
[let us know](https://camel.apache.org/community/support/).

We also love contributors, so
[get involved](https://camel.apache.org/community/contributing/) :-)

The Camel riders!
