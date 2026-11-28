import pymongo
from bson import ObjectId

client = pymongo.MongoClient('mongodb://localhost:27017/')
db = client['mini_soar']
doc_id = ObjectId('6abe04da422ea01bee01761f')

db.emailrecords.update_one(
    {'_id': doc_id},
    {'$set': {
        'headerAnalysis.domain_analysis': {
            'sender_domain': 'invoiceninja.com',
            'domain_age_days': 4750,
            'created_date': '2013-09-29',
            'expiry_date': '2028-09-29',
            'registrar': 'GoDaddy.com, LLC',
            'is_suspicious': False,
            'error': None
        }
    }}
)
print('SUCCESS_UPDATED_WHOIS')
