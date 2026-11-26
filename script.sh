#!/usr/bin/env bash
# author: 1mm0rT6L

read -e -p $'\001\033[1;38;2;26;26;26m\002Target:\001\033[0m\002 ' target

read -e -p $'\001\033[1;38;2;26;26;26m\002Virustotal API:\001\033[0m\002 ' VT_API

read -e -p $'\001\033[1;38;2;26;26;26m\002OTX Alienvault API:\001\033[0m\002 ' OTX_API

python3 -m pip install -q tldextract &>/dev/null

if [[ -z "$target" ]]; then
    echo "Error: Target is empty."
    exit 1
fi

target="${target#https://}"
target="${target#http://}"
target="${target%%/*}"

if [[ ! "$target" =~ ^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$ ]]; then
    echo "Error: Invalid domain."
    exit 1
fi

filename=$(python3 -c 'import tldextract,sys; print(tldextract.extract(sys.argv[1]).domain)' "$target")
path="results/$filename"

mkdir -p "$path"

VT=$(curl -s "https://www.virustotal.com/vtapi/v2/domain/report?apikey=$VT_API&domain=$target")

echo $VT | jq -r '.resolutions[]?.ip_address // empty' | sort -u >> $path/ip.txt

echo $VT| jq -r '.subdomains[]? // empty' | sort -u >> $path/sub_domain.txt

curl -s "https://urlscan.io/api/v1/search/" \
--data-urlencode "q=domain:$target" \
--data-urlencode "size=1000" |
jq -r '.results[]?.page?.ip // empty' |
sort -u >> $path/ip.txt

curl -s \
-H "X-OTX-API-KEY: $OTX_API" \
"https://otx.alienvault.com/api/v1/indicators/hostname/$target/url_list?limit=500&page=1" |
jq -r '.url_list[]?.url // empty' >> $path/url.txt

curl -s "https://web.archive.org/cdx/search/cdx?url=$target/*&output=json&fl=original&collapse=urlkey" \
| jq -r '.original[] // empty' >> $path/url.txt

curl -s "https://favicon-hash.kmsec.uk/api/?url=https://$target/favicon.ico" | jq -r '.favicon_hash // empty' > $path/hash_icon.txt

cat $path/ip.txt $path/sub_domain.txt $path/url.txt | httpx -sc -td -server -title > $path/Status.txt

echo -e "\nIPs:"
cat $path/ip.txt | while IFS= read -r line; do
    echo -e "\033[1;2;0;130;121m${line}\033[0m"
done

echo -e "\nSubdomains:"

cat $path/sub_domain.txt | while IFS= read -r line; do
    echo -e "\033[1;2;0;69;94m${line}\033[0m"
done

echo -e "\nURLs:"

cat $path/url.txt | while IFS= read -r line; do
    echo -e "\033[1;38;2;135;0;0m${line}\033[0m"
done

echo -e "\nStatus:"

cat $path/Status.txt
