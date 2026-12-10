# Needs attention

## Failed images (2026-12-09T17:59:27+00:00, batch4)

1 image(s) failed and will be substituted from the reserve list: ['busybox-httpd']

The queue was not stopped: each failed image is recorded in its own raw/<key>/status.json with the error, and the reserve run takes its place.

## Failed images (2026-12-09T17:59:57+00:00, batch4)

2 image(s) failed and will be substituted from the reserve list: ['busybox-httpd', 'redis-8']

The queue was not stopped: each failed image is recorded in its own raw/<key>/status.json with the error, and the reserve run takes its place.

## Failed images (2026-12-09T18:00:28+00:00, batch4)

4 image(s) failed and will be substituted from the reserve list: ['busybox-httpd', 'jetty', 'postgres-17-alpine', 'redis-8']

The queue was not stopped: each failed image is recorded in its own raw/<key>/status.json with the error, and the reserve run takes its place.

## Failed images (2026-12-09T18:40:21+00:00, batch4)

5 image(s) failed and will be substituted from the reserve list: ['busybox-httpd', 'jetty', 'postgres-17-alpine', 'redis-8', 'wolfi-nginx']

The queue was not stopped: each failed image is recorded in its own raw/<key>/status.json with the error, and the reserve run takes its place.

## Failed images (2026-12-09T18:40:51+00:00, batch4)

6 image(s) failed and will be substituted from the reserve list: ['busybox-httpd', 'jetty', 'openresty', 'postgres-17-alpine', 'redis-8', 'wolfi-nginx']

The queue was not stopped: each failed image is recorded in its own raw/<key>/status.json with the error, and the reserve run takes its place.

## Failed images (2026-12-09T18:41:21+00:00, batch4)

7 image(s) failed and will be substituted from the reserve list: ['busybox-httpd', 'jetty', 'mysql-8.0', 'openresty', 'postgres-17-alpine', 'redis-8', 'wolfi-nginx']

The queue was not stopped: each failed image is recorded in its own raw/<key>/status.json with the error, and the reserve run takes its place.

## Failed images (2026-12-09T18:41:52+00:00, batch4)

8 image(s) failed and will be substituted from the reserve list: ['busybox-httpd', 'jetty', 'mysql-8.0', 'openresty', 'postgres-17-alpine', 'redis-8', 's6-nginx', 'wolfi-nginx']

The queue was not stopped: each failed image is recorded in its own raw/<key>/status.json with the error, and the reserve run takes its place.

## Batch queue stopped (2026-12-09T19:10:24+00:00)

### What happened

batch4-stop is present: 2026-12-09T19:10:15Z process_exec_events dead since 2026-12-09T08:47:28Z; all 8 batch4 images failed minimum_process_events=0. Stopped manually after the sensor fault was diagnosed. rm this file after the sensor is working again.


### State

The batch stopped starting new images. Images already running finished their current run; runtime containers were removed by run_image.py. The Porygon stack was left running.

### Proposed command(s)

```bash
rm /Users/krishnansirosh/Desktop/fyp/porygon/Porygon/datasets/runtime/batch4-stop  # after the sensor is working again
```
