class Budget:
    def __init__(self, max_total_requests, max_endpoints_tested):
        try:
            self.max_total_requests = int(max_total_requests)
        except Exception:
            self.max_total_requests = 0
        try:
            self.max_endpoints_tested = int(max_endpoints_tested)
        except Exception:
            self.max_endpoints_tested = 0

        if self.max_total_requests < 0:
            self.max_total_requests = 0
        if self.max_endpoints_tested < 0:
            self.max_endpoints_tested = 0

        self.total_requests = 0
        self.endpoints_tested = 0
        self.stop_reason = ""

    def allow_request(self):
        if self.max_total_requests and self.total_requests >= self.max_total_requests:
            if not self.stop_reason:
                self.stop_reason = "max_total_requests"
            return False
        self.total_requests += 1
        return True

    def allow_endpoint(self):
        if self.max_endpoints_tested and self.endpoints_tested >= self.max_endpoints_tested:
            if not self.stop_reason:
                self.stop_reason = "max_endpoints_tested"
            return False
        self.endpoints_tested += 1
        return True

    def remaining_requests(self):
        if not self.max_total_requests:
            return 0
        r = self.max_total_requests - self.total_requests
        return r if r > 0 else 0
