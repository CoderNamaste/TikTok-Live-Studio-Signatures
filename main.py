import time
from algorithms import Xladon, XArgus


def generate_signature(config: dict):
    if "timestamp" not in config:
        config["timestamp"] = int(time.time())

    ladon = Xladon(config["aid"])
    _xladon = ladon.generate(
        int(config["timestamp"]),
        config["lc_id"]
    )
    argus = XArgus(config)
    _xargus = argus.generate(
        config["url_query"],
        config["x_ss_stub"],
        int(config["timestamp"])
    )
    return {
        "x-ladon": _xladon,
        "x-argus": _xargus,
        "x-khronos": config["timestamp"]
    }


if __name__ == "__main__":
    config = {
        "aid": "8311", # app aid
        "did": "7607816875636594780", #device id comes from register device endpoint 
        "lc_id": "1877999593", # app license id
        "sdk_ver_code": 83886115, # sdk version code
        "sdk_ver": "v05.00.00-ov-windows", # sdk version string
        "app_ver": "9.9.9.9", # app version string
        "timestamp": "1771529600", # fixed timestamp for testing, use int(time.time()) for current time
        "x_ss_stub": "99fd53ff8838b0d6e3004289d4d4992b", # md5 of payload of request body, can be empty string if not available
        "url_query": (
            "lc_id=1877999593&platform=windows"
            "&device_platform=windows&sdk_ver=v05.00.00-ov-windows"
            "&sdk_ver_code=83886115&aid=8311&sdkid=3019&subaid="
            "&iid=7607874657563827428&did=7607816875636594780"
            "&bd_did=&client_type=inhouse&region_type=ov&mode=2"
            "&app_ver=9.9.9.9&version_code=9.9.9.9"
        ) # full query string of the request, used for x-argus generation
    }

    sign = generate_signature(config)
    print(sign)