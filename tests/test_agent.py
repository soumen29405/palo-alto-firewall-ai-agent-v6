import unittest
from agent import review

class ReviewTests(unittest.TestCase):
    def test_pass(self):
        self.assertEqual([x['status'] for x in review([{'name':'a','action':'allow','log_end':'yes','security_profile':'strict'}])], ['PASS','PASS'])
    def test_fail(self):
        self.assertEqual([x['status'] for x in review([{'name':'a','action':'allow','log_end':'no','security_profile':'none'}])], ['FAIL','FAIL'])
    def test_unknown(self):
        self.assertEqual([x['status'] for x in review([{'name':'a','action':'allow','log_end':'','security_profile':''}])], ['UNKNOWN','UNKNOWN'])
    def test_deny_not_evaluated(self):
        self.assertEqual(review([{'name':'a','action':'deny'}]), [])
    def test_duplicate_name(self):
        self.assertIn('RULE_ID', [x['control'] for x in review([{'name':'a'},{'name':'a'}])])
    def test_empty(self):
        self.assertEqual(review([]), [])
    def test_invalid_logging_unknown(self):
        self.assertEqual(review([{'name':'a','action':'allow','log_end':'maybe','security_profile':'strict'}])[0]['status'], 'UNKNOWN')

if __name__ == '__main__':
    unittest.main()
