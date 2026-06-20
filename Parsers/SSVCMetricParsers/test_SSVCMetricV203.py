#  This file is part of the cve_investigator, a tool aimed at exploring CVEs
#  Copyright (c) 2026 Philippe Godbout
#
#  This program is free software: you can redistribute it and/or modify
#  it under the terms of the GNU General Public License as published by
#  the Free Software Foundation, either version 3 of the License, or
#  (at your option) any later version.
#
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#  GNU General Public License for more details.
#
#  You should have received a copy of the GNU General Public License
#  along with this program.  If not, see <https://www.gnu.org/licenses/>.

import json
import unittest

import SSVCMetricV203

class TestSSVC(unittest.TestCase):

    def test_valid_SSVC(self):
        single_ssvc = SSVCMetricV203.SSVCMetricV203(SSVC_TEST_DATA_VALID_V203_1)
        self.assertEqual(single_ssvc.exploitation, "poc")
        self.assertEqual(single_ssvc.automatable, "no")
        self.assertEqual(single_ssvc.technicalImpact, "partial")

        single_ssvc = SSVCMetricV203.SSVCMetricV203(SSVC_TEST_DATA_VALID_V203_2)
        self.assertEqual(single_ssvc.exploitation, "none")
        self.assertEqual(single_ssvc.automatable, "no")
        self.assertEqual(single_ssvc.technicalImpact, "partial")

    def test_invalid_CVSS(self):
        self.assertRaises(ValueError, SSVCMetricV203.SSVCMetricV203, SSVC_TEST_DATA_INVALID_V203_1)


SSVC_TEST_DATA_VALID_V203_1 = """{
    "ssvcV203": [
        {
          "source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
          "ssvcData": {
            "timestamp": "2026-06-02T14:56:28.448856Z",
            "id": "CVE-2026-10201",
            "options": [
              {
                "exploitation": "poc"
              },
              {
                "automatable": "no"
              },
              {
                "technicalImpact": "partial"
              }
            ],
            "role": "CISA Coordinator",
            "version": "2.0.3"
          }
        }
    ]}"""

SSVC_TEST_DATA_VALID_V203_2 = """{
    "ssvcV203": [
                {
                  "source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
                  "ssvcData": {
                    "timestamp": "2026-06-05T16:15:03.094871Z",
                    "id": "CVE-2026-11181",
                    "options": [
                      {
                        "exploitation": "none"
                      },
                      {
                        "automatable": "no"
                      },
                      {
                        "technicalImpact": "partial"
                      }
                    ],
                    "role": "CISA Coordinator",
                    "version": "2.0.3"
                  }
                }
    ]}"""

SSVC_TEST_DATA_INVALID_V203_1 = """{
    "ssvcV2033": [
                {
                  "source": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
                  "ssvcData": {
                    "timestamp": "2026-06-05T16:15:03.094871Z",
                    "id": "CVE-2026-11181",
                    "options": [
                      {
                        "exploitation": "none"
                      },
                      {
                        "automatable": "no"
                      },
                      {
                        "technicalImpact": "partial"
                      }
                    ],
                    "role": "CISA Coordinator",
                    "version": "2.0.3"
                  }
                }
    ]}"""