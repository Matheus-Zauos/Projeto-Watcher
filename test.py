import psutil

print(len(psutil.net_connections( kind="inet")))