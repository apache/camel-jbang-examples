# Route

<!-- group:start -->
The routing patterns: content-based router, splitter, aggregator, filter and multicast.

| Example | What you will see | Needs |
|---|---|---|
| [Content-based router](content-based-router/) | Three orders from three countries are read from the orders directory and a choice routes each by its country: the Danish order to local delivery, the German order to EU shipping without customs, the US order to export with a customs declaration; each branch logs what it did. | nothing |
| [Order lines](order-lines/) | Each order read from the orders directory is split into one message per line, the order id travels along in a variable, and the log shows the order, one pick line per line, and the parent's confirmation that all lines went to picking. | nothing |
| [Aggregator](aggregator/) | The warehouse reports each picked line on its own and the aggregator collects the lines of one order back into a shipment, correlated by the order id and complete when as many lines are in as the order had; each shipment is logged as JSON. | nothing |
| [Filter and multicast](filter-and-multicast/) | Three orders are read from the orders directory; a filter lets only the paid ones through and a multicast sends each paid order to both the warehouse route and the invoicing route, which log their part; the pending order is logged as received and goes no further. | nothing |
| [Enrich and deduplicate](enrich-and-dedupe/) | The three orders and a resent copy of ORD-1001 are read; an idempotent consumer accepts each order id once and logs the resent one as a duplicate, each accepted order is enriched with its customer's name and tier from customers/ with pollEnrich, and a wire tap writes a copy to audit/ without holding the order up. | nothing |
| [Dynamic routing](dynamic-routing/) | Each of the three orders goes to the warehouse of its country and to the billing of its status through a recipient list computed from the order; billing a paid order fails over from a primary invoice service that is down to a backup one, the pending order gets no invoice, and the US warehouse is throttled to one order per second. | nothing |
| [Batch file](batch-file/) | Two settlement files of the payment provider, 5000 payments each, are read line by line with a streaming split; each payment of 500 EUR or more is logged, the two lines whose amount is not a number go to rejects/ while the rest of the file goes on, and a summary line is logged when a file is done. | nothing |
| [Scatter-gather](scatter-gather/) | Two restock requests are sent to three suppliers at the same time with a multicast that waits at most two seconds; the slow supplier is left out, a supplier that answers 404 is logged and skipped, and Groovy picks the lowest price, with the shorter delivery time on the same price. | nothing |
| [Cache](cache/) | Six orders and a customer-changed notice are read in order; the Cache EIP keeps each customer from a slow customer service for ten seconds, so a second order of the same customer is served from the cache, the notice removes a customer from the cache with a bean call, and a customer the service does not know (404) is caught and never cached. | nothing |

Start with [Content-based router](content-based-router/); the examples read best in the order above, each one building on what the one before it set up.

Every example has a README that says what you will see, how it works, how to build it step by step and what to try changing, and how to run its test with `camel test run`.
<!-- group:end -->
