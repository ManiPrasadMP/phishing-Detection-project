from django import forms
from .models import PhishingDataset
from django.core.exceptions import ValidationError
class PhishingForm(forms.Form):
    url = forms.URLField(
        label='Enter URL',
        max_length=2000,  # Increased max length
        widget=forms.URLInput(attrs={
            'class': 'form-control',
            'placeholder': 'https://example.com'
        })
    )

# from .models import CyberbullyingDataset

# class CyberbullyingForm(forms.ModelForm):
#     class Meta:
#         model = CyberbullyingDataset
#         fields = ('text',)  # Only the 'text' field is needed for this form
#     def __init__(self, *args, **kwargs):
#         super(CyberbullyingForm, self).__init__(*args, **kwargs)
#         self.fields['text'].widget.attrs['placeholder'] = 'Enter the text to analyze'
#         self.fields['text'].widget.attrs['class'] = 'form-control'  
#     def clean_text(self):
#         text = self.cleaned_data['text']
#         if len(text.strip()) == 0:
#             raise ValidationError('Text cannot be empty.')
#         if len(text) > 1000:  # Optional: Limit the length of the text
#             raise ValidationError('Text is too long. Please enter less than 1000 characters.')
#         return text
