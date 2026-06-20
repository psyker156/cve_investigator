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
from types import SimpleNamespace

MANDATORY_SSVC_FIELDS = ["options",
                         "role",
                         "version"]

class SSVCMetricV203:
    """
    This class represents a single SSVC presented as a python object.
    The reason for this class to exist is to avoid users having to deal directly with raw CVE data.
    This class conforms to the CVE API Schema: https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema
    """

    def __init__(self, individual_ssvc):
        """
        The constructor for SSVC. Following this being called, the SSVC is fully populated and no additional
        information is required.
        :param individual_ssvc: The complete information directly from the JSON response for a single ssvc.
                               The parameter can either be a string or a json object.
                               https://docs.python.org/3/library/json.html
        """

        self.exploitation = None
        self.automatable = None
        self.technicalImpact = None

        # We want to be able to call the same constructor with either a string or json
        # The code bellow is what allows for this.
        ssvc_json = individual_ssvc
        if isinstance(individual_ssvc, str):
            ssvc_json = json.loads(individual_ssvc)

        if 'ssvcV203' in ssvc_json.keys():
            ssvc_json = ssvc_json['ssvcV203'][0]

        if not self.is_ssvc_valid(ssvc_json):
            raise ValueError('ERROR - SSVC missing required field')

        self.parse_inner_ssvc_options(ssvc_json['ssvcData']['options'])

    def is_ssvc_valid(self, ssvc):
        """
        This simply validates that the ssvc contains all the required fields
        :param ssvc: A single SSVC in json format
        :return: Boolean True if valid false otherwise.
        """
        return_value = True

        if 'ssvcData' not in ssvc.keys():
            return_value = False
            return return_value

        keys = ssvc['ssvcData'].keys()

        for mandatory_field in MANDATORY_SSVC_FIELDS:
            if mandatory_field not in keys:
                return_value = False
                break

        return return_value

    def parse_inner_ssvc_options(self, options):
        """
        This simply parses the inner fields that we want to keep
        :param options: json object of the SSVC options field
        """
        for option in options:
            if 'exploitation' in option.keys():
                self.exploitation = option['exploitation']
            if 'automatable' in option.keys():
                self.automatable = option['automatable']
            if 'technicalImpact' in option.keys():
                self.technicalImpact = option['technicalImpact']
