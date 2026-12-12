# Person D reproduction steps
### Run from inside a clone of the target repo, use two terminals

## From the first terminal:
* The server must continuously run for the entire attack:
    `GNOMES_ALLOW_DEMO_IP_HEADER=1 venv/bin/python run.py`

## From the second terminal:
* Set the local host base URL as:
    `HOST=http://localhost:8000`

* Login as user2 to save the cookie and CSRF token, as well as the admin:
    `CSRF2=$(curl -s -c u2 -H 'Content-Type: application/json' -d '{"username":"user2","password":"User2Pass!23"}' $HOST/api/login | python3 -c 'import sys,json;print(json.load(sys.stdin)["csrf_token"])')`
    `curl -s -c ad -H 'Content-Type: application/json' -d '{"username":"admin","password":"AdminPass!23"}' $HOST/api/login >/dev/null`

* Requirement a: The User2 cannot read/edit/delete User1's private item, you should expect a HTTP 403 response with the item unchanged.
    `curl -s -b u2 $HOST/api/items/3 -w ' %{http_code}\n'`
    `curl -s -b u2 -X PUT -H "X-CSRF-Token: $CSRF2" -H 'Content-Type: application/json' -d '{"name":"X"}' $HOST/api/items/3 -w ' %{http_code}\n'`
    `curl -s -b u2 -X DELETE -H "X-CSRF-Token: $CSRF2" $HOST/api/items/3 -w ' %{http_code}\n'`
    `sqlite3 data/inventory.db 'SELECT id,name FROM items WHERE id=3;'`

* Requirement b: Anonymous can see the public items only, you should expect to see a HTTP 403 response on item 3 and a 200 on the public items
    `curl -s $HOST/api/items/3 -o /dev/null -w 'anon item3 %{http_code}\n'`
    `curl -s $HOST/api/items/4 -o /dev/null -w 'anon item4 %{http_code}\n'`
    `curl -s -b u2 $HOST/api/items/1 -o /dev/null -w 'user 2 item1 %{http_code}\n'`

* Requirement c: Admin only access, so expect a HTTP 403 error response from User2 and a HTTP 200 response from the admin (blocked vs. passing)
    `curl -s -b u2 $HOST/api/admin/users -o /dev/null -w 'user2 %{http_code}\n'`
    `curl -s -b ad $HOST/api/admin/users -o /dev/null -w 'admin %{http_code}\n'`

* Requirement d: The CSRF token is required on any writes, so expect a HTTP 403 error in response for both inputs
    `curl -s -b u2 -X POST -H 'Content-Type: application/json' -d '{"name":"t","sku":"t","quantity":"1","price":"1"}' $HOST/api/items -o /dev/null -w 'no token %{http_code}\n'`
    `curl -s -b u2 -X POST -H 'X-CSRF-Token: fake' -H 'Content-Type: application/json' -d '{"name":"t","sku":"t","quantity":"1","price":"1"}' $HOST/api/items -o /dev/null -w 'fake token %{http_code}\n'`

## For the attack, replay User1's stolen cookie from across networks
* Login from 203.0.113.9 and then replay the same cookie from the different addresses:
    `curl -s -c u1 -H 'X-Demo-Client-IP: 203.0.113.9' -H 'Content-Type: application/json' -d '{"username":"user1","password":"User1Pass!23"}' $HOST/api/login >/dev/null`
    `curl -s -b u1 -H 'X-Demo-Client-IP: 203.0.113.9' $HOST/api/items/3 -o /dev/null -w 'victim %{http_code}\n'`
    `curl -s -b u1 -H 'X-Demo-Client-IP: 203.0.113.50' $HOST/api/items/3 -o /dev/null -w 'same /24 %{http_code}\n'`
    `curl -s -b u1 -H 'X-Demo-Client-IP: 198.51.100.7' $HOST/api/items/3 -o /dev/null -w 'diff /24 %{http_code}\n'`
    `curl -s -b u1 -H 'X-Demo-Client-IP: 203.0.113.9' $HOST/api/items/3 -o /dev/null -w 'victim one more %{http_code}\n'`
    `sqlite3 data/inventory.db "SELECT event_type,details FROM security_events WHERE event_type='session_replay_ip_mismatch';"`
* NOTE: The last line lists every replay-mismatch since that the server has logged, so it prints one row for each time the attack has been run against the database. If you have run it more than once it will show multiple rows. If you wish it to only print once, rerun setup.sh before hand so you only get one row. 