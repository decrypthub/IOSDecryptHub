"""显式授权设备的 live 读取和拒绝路径；不执行任何业务函数。"""
from device_test_client import raw_device_call, require_device_environment
import argparse
import json
import unittest


class LiveTraceTests(unittest.TestCase):
    device_url=""
    trace_id=""
    def raw(self, name, arguments=None):
        return raw_device_call(name, arguments)
    def call(self, name, arguments=None):
        result = raw_device_call(name, arguments)
        self.assertTrue(result["ok"], result)
        return result["data"]
    def test_actual_capabilities(self):
        c=self.call("get_capabilities")
        self.assertTrue(c["capabilities"]["trace_live"])
        self.assertTrue(c["capabilities"]["native_stack_unwind"])
        self.assertEqual(c["stackUnwind"]["maxFrames"],256)
        self.assertEqual(c["liveTrace"]["budgetAction"],"stop recording; continue original")
    def test_reject_before_state_change(self):
        generation=self.call("get_capabilities")["processGeneration"]
        before=self.call("list_hooks")
        base={"process_generation":generation,"slot":0,"normal_return":True}
        bad=[{"normal_return":False},{"normal_return":1},{"normal_return":"true"},
             {"slot":True},{"slot":-1},{"slot":256},{"slot":2**32},
             {"max_insns":0},{"max_insns":8193},{"max_insns":2**32+1},
             {"max_ms":0},{"max_ms":10001},{"max_ms":True},
             {"process_generation":"old-generation"}]
        for patch in bad:
            with self.subTest(patch=patch):self.assertTrue((not self.raw("trace_live_arm",{**base,**patch})["ok"]))
        self.assertTrue((not self.raw("trace_live_cancel",{"trace_id":self.trace_id,"process_generation":"old-generation"})["ok"]))
        self.assertEqual(before,self.call("list_hooks"))
    def test_immutable_paged_real_context(self):
        first=self.call("trace_live_read",{"trace_id":self.trace_id,"limit":2})
        again=self.call("trace_live_read",{"trace_id":self.trace_id,"limit":2})
        self.assertEqual(first,again)
        self.assertEqual(first["state"],"completed")
        self.assertTrue(first["callCompleted"])
        self.assertFalse(first["syntheticCall"])
        self.assertFalse(first["inputPointerSubstitution"])
        self.assertEqual(len(first["entry"]["q0_q31"]),32)
        self.assertEqual(len(first["instructions"][0]["x0_x30"]),31)
        self.assertEqual(len(first["instructions"][0]["q0_q31"]),32)
        for patch in [{"offset":-1},{"limit":0},{"limit":257},{"limit":True},{"offset":1.5}]:
            with self.subTest(patch=patch):self.assertTrue((not self.raw("trace_live_read",{"trace_id":self.trace_id,**patch})["ok"]))

if __name__=="__main__":
    fixture_binding = require_device_environment()
    parser=argparse.ArgumentParser(description=__doc__)
    parser.set_defaults(device_url=fixture_binding.url)
    parser.add_argument("--trace-id",required=True,help="run_live_selftest 返回的当前进程内已完成自有 trace")
    args=parser.parse_args();LiveTraceTests.device_url=args.device_url;LiveTraceTests.trace_id=args.trace_id
    unittest.main(argv=[__file__],verbosity=2)
