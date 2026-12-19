# Guide de démarrage — 6NLG

## Installation

python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-lock.txt
python -m pip check

## Point d'entrée unique

python main.py --help

## Cisco

python main.py audit configs_test/cisco/R1.cfg --vendor cisco --out outputs/cisco

## FortiOS

python main.py audit configs_test/fortios/fortigate-compliant.txt --vendor fortios --out outputs/fortios

## Juniper

python main.py audit configs_test/juniper/juniper-junos-compliant.txt --vendor juniper --out outputs/juniper

## Squid

python main.py audit configs_test/squid/SQ-C01/squid.conf --vendor squid --scope complete --out outputs/squid

## NGINX

python main.py audit configs_test/nginx/NG-C01/nginx.conf --vendor nginx --scope complete --out outputs/nginx

## Topologie

python main.py topology --full

## Interface Web

python main.py web --port 5050

## Tests

cd web
PYTHONPATH=. python -m unittest tests.test_integration_offline tests.test_web_integration tests.test_complementarity_http -v
