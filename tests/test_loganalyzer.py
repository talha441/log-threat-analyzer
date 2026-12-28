import unittest,sys,os
sys.path.insert(0,os.path.dirname(os.path.dirname(__file__)))
from loganalyzer import analyze
class T(unittest.TestCase):
 def test_sqli(self):self.assertEqual(analyze(['1.2.3.4 GET /?id=1 UNION SELECT password'])['suspicious'],1)
 def test_clean(self):self.assertEqual(analyze(['1.2.3.4 GET /index.html 200'])['suspicious'],0)
if __name__=='__main__':unittest.main()
