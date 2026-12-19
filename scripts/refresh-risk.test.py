"""Deterministic parser tests; no network or live observations."""
import runpy
import unittest

m=runpy.run_path('scripts/refresh-risk.py',run_name='risk_test')
class TestPublicParsers(unittest.TestCase):
    def test_h10(self):
        html='Historical Rates for the Brazilian Real<tr><th scope="row"> 2-JAN-24 </th><td> 4.92 </td></tr><tr><th>3-JAN-24</th><td>ND</td></tr>'
        self.assertEqual(m['parse_h10'](html,'Brazilian Real'),{'2024-01-02':4.92})
        with self.assertRaises(ValueError): m['parse_h10'](html,'Mexican Peso')
    def test_cot(self):
        row={'cftc_contract_market_code':'133741','report_date_as_yyyy_mm_dd':'2024-01-02T00:00:00.000','open_interest_all':'100','asset_mgr_positions_long':'40','asset_mgr_positions_short':'12'}
        self.assertEqual(m['parse_cot']([row])['COT_BTC'],{'2024-01-02':28.0})
        with self.assertRaises(ValueError): m['parse_cot']([row,row])
        with self.assertRaises(ValueError): m['parse_cot']([{**row,'open_interest_all':'0'}])
        with self.assertRaises(ValueError): m['parse_cot']([{**row,'cftc_contract_market_code':'unknown'}])
if __name__=='__main__': unittest.main()
