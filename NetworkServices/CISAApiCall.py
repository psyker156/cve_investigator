#  This file is part of the cve_investigator, a tool aimed at exploring CVEs
#  Copyright (c) 2025 Philippe Godbout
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

from NetworkServices.CallUrlBasedRestAPI import call_url_based_rest_api

# All the CISA api documentation can be found https://www.cisa.gov/known-exploited-vulnerabilities-catalog

KEV_JSON_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

def _validate_kev_response(data):
    if not isinstance(data, dict):
        raise ValueError('KEV response must be a dictionary')
    if 'dateReleased' not in data:
        raise ValueError('KEV response missing required field: dateReleased')
    if 'vulnerabilities' not in data:
        raise ValueError('KEV response missing required field: vulnerabilities')
    if not isinstance(data['vulnerabilities'], list):
        raise ValueError('KEV vulnerabilities must be a list')
    
    required_kev_fields = {'cveID', 'dateAdded', 'dueDate', 'knownRansomwareCampaignUse', 
                           'notes', 'vendorProject', 'vulnerabilityName', 'product', 
                           'requiredAction', 'shortDescription'}
    
    for vuln in data['vulnerabilities']:
        if not isinstance(vuln, dict):
            raise ValueError('Each vulnerability must be a dictionary')
        missing_fields = required_kev_fields - set(vuln.keys())
        if missing_fields:
            raise ValueError(f'Vulnerability missing required fields: {missing_fields}')
    
    return True

def call_cisa_kev():
    response = call_url_based_rest_api(KEV_JSON_URL)
    data = json.loads(response)
    _validate_kev_response(data)
    return data
