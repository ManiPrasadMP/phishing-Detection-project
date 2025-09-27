#from scipy.sparse import csr_matrix 
# Create your views here.
from django.shortcuts import render,HttpResponse
from django.core.mail import send_mail
from django.conf import settings
from django.template.loader import render_to_string
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GridSearchCV
# Create your views here.
from django.shortcuts import render, redirect
from django.http import HttpResponse
from .models import PhishingDataset
from .forms import PhishingForm
# from .forms import CyberbullyingForm
from sklearn.feature_extraction.text import TfidfVectorizer
from keras.models import Sequential
from keras.layers import GRU, Dense, Dropout
import transformers
import re
TF_ENABLE_ONEDNN_OPTS=0
# Load the phishing dataset
def load_dataset():
    try:
        dataset = pd.read_csv('App/Data/dataset.csv')
        # print(dataset.head())
        # print(f"Dataset loaded with shape: {dataset.shape}")
        # print(f"Dataset columns: {dataset.columns.tolist()}")
        
        # Rename URLURL_Length to url if it contains the URLs
        if 'URLURL_Length' in dataset.columns:
            dataset = dataset.rename(columns={'URLURL_Length': 'url'})
        
        # Use Target as the label column
        if 'Target' in dataset.columns:
            dataset = dataset.rename(columns={'Target': 'label'})
        
        # Verify the required columns exist
        if 'url' not in dataset.columns or 'label' not in dataset.columns:
            print("Could not find required columns. Using URLURL_Length for URLs and Target for labels")
            return None
            
        return dataset
    except Exception as e:
        print(f"Error loading dataset: {str(e)}")
        return None

# Preprocess the data
def preprocess_data(data):
    try:
        # Extract features for the model - using actual column names from dataset
        feature_columns = [
            'having_IPhaving_IP_Address',
            'url',
            'having_At_Symbol',
            'Shortining_Service',
            
            'double_slash_redirecting',
            'Prefix_Suffix',
            'having_Sub_Domain',
            'SSLfinal_State',
            'Domain_registeration_length',
            'Favicon',
            'port',
            'HTTPS_token',
            'Request_URL',
            'URL_of_Anchor',
            'Links_in_tags',
            'SFH',
            'Submitting_to_email',
            'Abnormal_URL',
            'Redirect',
            'on_mouseover',
            'RightClick',
            'popUpWidnow',
            'Iframe',
            'age_of_domain',
            'DNSRecord',
            'web_traffic',
            'Page_Rank',
            'Google_Index',
            'Links_pointing_to_page',
            'Statistical_report'
        ]
        
        # print("Processing features...")
        # print(f"Available columns: {data.columns.tolist()}")
        
        # Verify all columns exist
        missing_columns = [col for col in feature_columns if col not in data.columns]
        if missing_columns:
            raise ValueError(f"Missing columns: {missing_columns}")
        
        # Use all available features
        X = data[feature_columns].values
        y = data['label'].values  # Changed from Target to label
        
        print(f"Feature matrix shape: {X.shape}")
        print(f"Target vector shape: {y.shape}")
        
        # Split the data
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
        
        # Reshape for GRU (samples, timesteps, features)
        X_train = X_train.reshape((X_train.shape[0], 1, X_train.shape[1]))
        X_test = X_test.reshape((X_test.shape[0], 1, X_test.shape[1]))
        
        return X_train, X_test, y_train, y_test
    except Exception as e:
        print(f"Error in preprocessing: {str(e)}")
        print(f"Available columns: {data.columns.tolist()}")
        raise

        # parser = ['https://web.whatsapp.com','https://www.wikipedia','https://chatgpt.com/','https://www.iplt20.com/','https://www.naukri.com/']

# Train the RNN-GRU model
def train_rnn_gru(X_train, y_train):
    try:
        model = Sequential()
        model.add(GRU(64, input_shape=(1, X_train.shape[2])))
        model.add(Dropout(0.2))  # Updated input shape
        model.add(Dense(1, activation='sigmoid'))
        model.compile(loss='binary_crossentropy', optimizer='adam', metrics=['accuracy'])
        
        print("Model summary:")
        model.summary()
        
        model.fit(X_train, y_train, epochs=30, batch_size=32, validation_split=0.2, verbose=1)
        return model
    except Exception as e:
        print(f"Error in training: {str(e)}")
        raise

# Make predictions
def make_predictions(model, X_test):
    predictions = model.predict(X_test)
    return predictions

# Evaluate the model
def evaluate_model(y_test, predictions):
    accuracy = accuracy_score(y_test, predictions)
    return accuracy
import tldextract
from urllib.parse import urlparse
def extract_url_features(url):
    """
    Extract numerical features from a given URL for phishing detection.
    Returns a list of extracted features.
    """

    # 1. URL Length
    url_length = len(url)

    # 2. Presence of IP Address in URL
    ip_pattern = r'((\d{1,3}\.){3}\d{1,3})|([0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4}){7})'
    has_ip = 1 if re.search(ip_pattern, url) else 0

    # 3. Presence of '@' Symbol
    has_at_symbol = 1 if "@" in url else 0

    # 4. Presence of "-" in Domain (Phishers use hyphens)
    domain = urlparse(url).netloc
    has_hyphen = 1 if "-" in domain else 0

    # 5. Number of Dots in URL
    dot_count = url.count('.')

    # 6. Use of URL Shortening Services
    shortening_services = ["bit.ly", "goo.gl", "tinyurl", "ow.ly", "is.gd", "t.co"]
    uses_shortener = 1 if any(service in url for service in shortening_services) else 0

    # 7. Presence of Multiple Subdomains
    extracted = tldextract.extract(url)
    subdomain = extracted.subdomain
    subdomain_count = subdomain.count('.') if subdomain else 0
    has_many_subdomains = 1 if subdomain_count > 1 else 0

    # 8. Presence of Suspicious Words
    phishing_words = ["secure", "account", "update", "login", "banking", "verify", "password", "free", "win", "click"]
    contains_phishing_word = 1 if any(word in url.lower() for word in phishing_words) else 0

    # 9. HTTPS Usage (Checking "https" in Scheme)
    uses_https = 1 if urlparse(url).scheme == "https" else 0

    # 10. Presence of Port Number in URL
    has_port = 1 if ":" in domain else 0

    # Return feature array
    features = [
        url_length, has_ip, has_at_symbol, has_hyphen, dot_count, uses_shortener,
        has_many_subdomains, contains_phishing_word, uses_https, has_port
    ]

    return np.array(features)

# Phishing detection view
def Phishing(request):
    if request.method == 'POST':
        form = PhishingForm(request.POST)
        if form.is_valid():
            try:
                url = form.cleaned_data['url']
                print(f"Processing URL: {url}")
                
                # Extract features from the URL
                url_features = extract_url_features(url)
                # Load and preprocess the dataset
                dataset = load_dataset()
                if dataset is None or dataset.empty:
                    return render(request, 'phish.html', {
                        'form': form,
                        'error': 'Dataset could not be loaded'
                    })
                
                # Preprocess the data and train model
                try:
                    X_train, X_test, y_train, y_test = preprocess_data(dataset)
                    model = train_rnn_gru(X_train, y_train)
                    
                    # Prepare the input URL features
                    url_features = np.array(url_features).reshape(1, 1, -1)
                    
                    # Make prediction
                    result = make_predictions(model, url_features)
                    print(result[0][0])
                    if result[0][0] > 0.5:
                        return render(request, 'phish.html', {
                            'form': form,
                            'result': 'Warning: Potential Phishing URL Detected!',
                            'is_phishing': True
                        })
                    else:
                        return render(request, 'phish.html', {
                            'form': form,
                            'result': 'Safe: This appears to be a legitimate URL.',
                            'is_phishing': False
                        })
                except Exception as e:
                    print(f"Error in processing: {str(e)}")
                    return render(request, 'phish.html', {
                        'form': form,
                        'error': 'Error processing URL'
                    })
                    
            except Exception as e:
                print(f"General error: {str(e)}")
                return render(request, 'phish.html', {
                    'form': form,
                    'error': 'An unexpected error occurred'
                })
        else:
            return render(request, 'phish.html', {
                'form': form,
                'error': 'Please enter a valid URL'
            })
    else:
        form = PhishingForm()
    return render(request, 'phish.html', {'form': form})

def about(request):
    return render(request,"about.html")

def contact(request):

    if(request.method == "POST"):
        name = request.POST.get('name')
        email = request.POST.get('email')
        message = request.POST.get('message')
        send_mail(
            'Contact Form Submission',
            f'Name: {name}\nEmail: {email}\nMessage: {message}',
            settings.EMAIL_HOST_USER,
            ['maniMP08RCB@gmail.com'],
            fail_silently=False,
        )

        return HttpResponse('Thank you for contacting us!')
    else:
        return render(request, 'contact.html')
def index(request):
    return render(request,"index.html")
def About(request):
    return render(request,"Abt.html")



def extract_url_features(url):
    """Extract features from a URL matching the dataset features"""
    features = [
        # having_IPhaving_IP_Address
        1 if re.match(r'\d+\.\d+\.\d+\.\d+', url) else 0,
        
        # url (URL length feature)
        len(url),  # Changed to actual length instead of binary
        
        # Shortining_Service
        1 if any(service in url.lower() for service in ['banking', 'verify', 'password','bit.ly','free','gifts', 'tinyurl', 'goo.gl','Bet','cash','mybank','verify']) else 0,
        
        # having_At_Symbol
        0 if '@' in url else 1,
        
        # double_slash_redirecting
        1 if '//' in url[8:] else 0,  # Check after protocol
        
        # Prefix_Suffix
        1 if '-' in url.split('/')[2] else 0,  # Check domain part
        
        # having_Sub_Domain
        1 if url.count('.') > 3 else 0,
        
        # SSLfinal_State
        1 if url.startswith('https') else -1,
        
        # Domain_registeration_length
        0,  # Would need external API to check
        
        # Favicon
        1 if '/favicon.ico' in url else 0,
        
        # port
        1 if re.search(r':[0-9]+', url) else 0,
        
        # HTTPS_token
        1 if 'https' in url.split('://')[1] else 0,
        
        # Request_URL
        0,  # Would need to analyze page content
        
        # URL_of_Anchor
        0,  # Would need to analyze page content
        
        # Links_in_tags
        0,  # Would need to analyze page content
        
        # SFH
        0,  # Would need to analyze page content
        
        # Submitting_to_email
        1 if 'mail()' in url or 'mailto:' in url else 0,
        
        # Abnormal_URL
        0,  # Would need to analyze page content
        
        # Redirect
        1 if 'redirect' in url.lower() or 'forward' in url.lower() else 0,
        
        # on_mouseover
        0,  # Would need to analyze page content
        
        # RightClick
        0,  # Would need to analyze page content
        
        # popUpWidnow
        0,  # Would need to analyze page content
        
        # Iframe
        0,  # Would need to analyze page content
        
        # age_of_domain
        0,  # Would need external API to check
        
        # DNSRecord
        0,  # Would need external API to check
        
        # web_traffic
        0,  # Would need external API to check
        
        # Page_Rank
        0,  # Would need external API to check
        
        # Google_Index
        1,  # Assuming Google URLs are indexed
        
        # Links_pointing_to_page
        0,  # Would need external API to check
        
        # Statistical_report
        0,  # Would need external API to check
    ]
    
    print(f"Extracted {len(features)} features for URL")
    return features