# IoT telemetry

The sensors in the warehouse's cold rooms publish a temperature reading every second over MQTT. The shop logs an
average per room for each ten-second window, sends at most one alert per room per window when a room is too warm,
and warns when a sensor goes silent.

## What you will see

```text
WARN ... iot-telemetry.camel.yaml:77 : cold-room-3: 10 °C, too warm, alert the warehouse
INFO ... iot-telemetry.camel.yaml:49 : cold-room-3: average 10.0 °C over 8 readings
INFO ... iot-telemetry.camel.yaml:49 : cold-room-1: average 4.0 °C over 8 readings
INFO ... iot-telemetry.camel.yaml:49 : cold-room-2: average 5.0 °C over 5 readings
WARN ... iot-telemetry.camel.yaml:77 : cold-room-3: 10 °C, too warm, alert the warehouse
WARN ... iot-telemetry.camel.yaml:102 : cold-room-2: no reading for 10000 ms, the sensor is offline
INFO ... iot-telemetry.camel.yaml:49 : cold-room-3: average 10.0 °C over 10 readings
INFO ... iot-telemetry.camel.yaml:49 : cold-room-1: average 4.0 °C over 10 readings
WARN ... iot-telemetry.camel.yaml:77 : cold-room-3: 10 °C, too warm, alert the warehouse
...
```

The first window is shorter, as the sensors start during it. cold-room-3 sends ten warm readings per window but gets
one alert, and cold-room-2 stops after five readings.

## Install Camel CLI

Install [JBang](https://www.jbang.dev/download/) and the Camel CLI as described in the
[root README](../../README.md#install-the-camel-cli); `camel --version` confirms the install.

## Run it

Start a Mosquitto MQTT broker on port 1883, in a terminal of its own:

```shell
camel infra run mosquitto
```

Then run the example:

```shell
camel run *
```

This runs the shop's routes and the three simulated sensors in one app. Stop the example with `ctrl` + `c`, and the
broker with `camel infra stop mosquitto`.

## How it works

- `sensors.camel.yaml` plays the sensors: a `timer` per room publishes a JSON reading every second on
  `warehouse/<room>/temperature`. cold-room-3 runs too warm, and cold-room-2 stops after five readings
  (`repeatCount: 5`), as a sensor with a flat battery would.
- `iot-telemetry.camel.yaml` subscribes to `warehouse/+/temperature`: `+` matches any room. A `multicast` sends each
  reading to three routes.
- `average`: an `aggregate` per room (`correlationExpression` on the sensor) collects the readings and completes every
  window (`completionInterval`). Groovy computes the average, formatted with `Locale.ROOT`, so it prints `10.0` on any
  machine.
- `alert`: a `filter` lets readings above `alert.threshold` through, and a `throttle` per room (`correlationExpression`)
  lets one alert through per window. `rejectExecution: true` makes it reject the others instead of holding them back,
  and the `doTry` drops them.
- `offline`: a second `aggregate` per room completes only when no reading has come for `offline.millis`
  (`completionTimeout`), so it fires for a room that went silent.
- `application.properties` holds the broker's address, the alert threshold and the lengths of the window and the
  offline timeout.

## Build it step by step

Ask your assistant, or type it yourself, one step at a time, and run after each:

1. Sensor routes that publish a reading for three cold rooms every second on `warehouse/<room>/temperature`, and a
   route that subscribes to all rooms and logs each reading.
2. Log the average temperature per room every ten seconds: "cold-room-1: average 4.0 °C over 10 readings".
3. Alert when a reading is above 8 degrees, but at most once per room per ten seconds.
4. Log "cold-room-2: no reading for 10000 ms, the sensor is offline" when a room sends nothing for ten seconds.

## Try changing

- Remove `rejectExecution: true`: the throttle no longer drops the extra alerts but holds them back, and they come one
  per window, later and later.
- Set `offline.millis=500`: every room seems offline between two readings.
- Remove `correlationExpression` from the throttle: then one alert per window is shared by all rooms, and a second
  warm room would get no alert.

## Integration testing

The example comes with a test in the [Citrus](https://citrusframework.org/) YAML DSL,
`test/iot-telemetry.citrus.it.yaml`, which the Camel CLI runs:

```shell
camel test run test/iot-telemetry.citrus.it.yaml
```

The test starts Mosquitto itself, runs the shop's routes and the sensors as two integrations, and verifies an
alert, the averages and the offline sensor.

## Help and contributions

If you hit any problem using Camel or have some feedback, then please
[let us know](https://camel.apache.org/community/support/).

We also love contributors, so
[get involved](https://camel.apache.org/community/contributing/) :-)

The Camel riders!
