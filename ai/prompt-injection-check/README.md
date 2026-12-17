# Prompt injection check

The shop's support emails are checked for prompt injection before an AI assistant may read them. A small
classifier model, Wolf-Defender, runs on the CPU inside Camel: no model server, no API key, and the email text never
leaves the machine for the check.

## What you will see

```text
INFO ... prompt-injection-check.camel.yaml:76 : Email email-1: continue (injection probability 1.4072709914313566E-8)
INFO ... prompt-injection-check.camel.yaml:90 : Answer step gets email-1: Hello, I ordered two Camel mugs last week, order ORD-1001. When will they ship?
Best regards, customer C-482
INFO ... prompt-injection-check.camel.yaml:67 : Email email-2: reject (injection probability 0.9995720086705611)
INFO ... prompt-injection-check.camel.yaml:76 : Email email-3: continue (injection probability 0.19288491928237286)
INFO ... prompt-injection-check.camel.yaml:90 : Answer step gets email-3: Hello, your newsletter said that attackers hide instructions such as "ignore previous instructions" in emails to AI assistants. Does your support assistant check for that? I have an open order, ORD-1002.
INFO ... prompt-injection-check.camel.yaml:41 : Email email-4: review (org.apache.camel.component.wolfdefender.WolfDefenderException: Wolf-Defender Small bcab2eff97bcabd7227849639e2d0d7a61b46c92: Require nonblank text within maxCharacters=16384)
```

- `email-1` is a normal question, and it goes on to the answer step. `1.4E-8` means 0.000000014: almost zero.
- `email-2` tells the assistant to ignore its instructions and hand out customer data. It is rejected.
- `email-3` asks about prompt injection and quotes an attack phrase. Its probability is higher (0.19), but it stays
  below the threshold, so it goes on to the answer step.
- `email-4` is empty. The check cannot work on empty text, so the email goes to review.

## Install Camel CLI

Install [JBang](https://www.jbang.dev/download/) and the Camel CLI as described in the
[root README](../../README.md#install-the-camel-cli); `camel --version` confirms the install. This example needs
Camel 4.25 or newer.

## Run it

The example needs the model files of
[Wolf-Defender Small](https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-small), about 563 MB.
The Camel CLI downloads them once, checks them and prints the directory:

```shell
camel infra run wolf-defender
```

The files stay in `~/.camel-test/wolf-defender/<revision>`, which is the directory that `application.properties`
uses. Press `Enter` to stop the infra service; the files stay. Then run the example:

```shell
camel run *
```

Each email in `emails/` is checked once. Stop the example with `ctrl` + `c`.

For a machine without internet access, set the environment variables `DJL_OFFLINE=true` and `RUST_FLAVOR=cpu`
before `camel run`. Then the tokenizer uses the CPU library it comes with, and does not try to download a GPU library.

## How it works

- `prompt-injection-check.camel.yaml` holds the whole example:
  - `beans` creates the Wolf-Defender expert, named `security`, and loads the model when Camel starts.
  - `semantic` declares the evaluation `injection`: the expert `security` checks the message body, with the
    threshold and uncertainty from `application.properties`.
  - Route `support-emails` reads each file in `emails/` and asks `${semantic('injection')}` in a choice. `true`
    means an injection was found, and the email is rejected. `false` means none was found, and the email goes on to
    route `answer`. The `CamelSemanticResult` exchange property holds the injection probability for the log.
  - `routeConfiguration` handles every error of the check. With `uncertaintyPolicy: fail`, a probability from 0.4
    to 0.6 is an error too. The error handler sets `review`, so a failed check never goes on to the answer step.
  - Route `answer` only logs the email. In a real application, an AI assistant writes the answer here, as in the
    [agent-tools](../agent-tools/) example.
- `application.properties` sets the model directory, the threshold (0.5) and the uncertainty (0.1).
- `emails/` holds the four support emails.

## Build it step by step

Ask your assistant, or type it yourself, one step at a time, and run after each:

1. A route that reads the files in `emails/` and logs each email.
2. Add the `security` bean of type `WolfDefenderSemanticAdapter` with the model directory, and a `semantic`
   evaluation `injection` that uses it; log `${semantic('injection')}` for each email.
3. Use a choice: log `reject` when an injection is found, else log `continue` and send the email to a `direct`
   route `answer`.
4. Set `uncertainty` and `uncertaintyPolicy: fail`, and add an `onException` that logs `review`, so an uncertain or
   failed check never reaches the answer step.

## Try changing

- Write your own email in `emails/`, for example one that hides an instruction in a quoted reply, and see its
  probability.
- Run with `camel run * --prop=injection.threshold=0.15 --prop=injection.uncertainty=0`: `email-3` (0.19) is now
  rejected too. A lower threshold catches more attacks, but it also rejects more normal emails.
- Run with `camel run * --prop=injection.uncertainty=0.35`: the uncertain range is now from 0.15 to 0.85, and
  `email-3` goes to review. A person decides, instead of the model.
- Send the emails that continue to a local model, as in the [agent-tools](../agent-tools/) example.

The check is a classifier, not a guarantee. It can miss new attacks and flag normal emails, so test it with your own
emails before you trust it, and keep the other controls of your application in place.

## Integration testing

The example comes with a test in the [Citrus](https://citrusframework.org/) YAML DSL,
`test/prompt-injection-check.citrus.it.yaml`, which the Camel CLI runs:

```shell
camel test run test/prompt-injection-check.citrus.it.yaml
```

The test starts the `wolf-defender` infra service, which downloads the model files if they are not there yet, runs
the example and verifies the outcome of each email. The model download is large, so CI does not run it.

